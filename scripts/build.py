#!/usr/bin/env python3
"""Build data/cves.json for the CVE Watcher site.

Standard library only, so there is nothing to install and nothing to audit
beyond this file.

How state works: there is no database and nothing is committed to the repo.
Each run downloads the data file the live site is already serving
(STATE_URL), applies whatever changed upstream since then, and writes a new
file that the workflow deploys back to GitHub Pages.

Sources
  CVE Program   github.com/CVEProject/cvelistV5 (records include CISA
                Vulnrichment data in their ADP container)
  CISA KEV      known exploited vulnerabilities catalog
  FIRST EPSS    daily exploit probability scores

Environment variables (all optional)
  STATE_URL      URL of the live data/cves.json
  STATE_FILE     local path to a previous cves.json (for testing)
  OUT_DIR        output directory, default "_site"
  RETAIN_DAYS    how long a CVE stays listed after its last change (14)
  BACKFILL_DAYS  how far back the first run reaches (7)
  MAX_FETCH      cap on CVE records downloaded per run (4000)
  WORKERS        parallel downloads (8)
"""
from __future__ import annotations

import concurrent.futures as cf
import gzip
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/"
DELTA_LOG_URL = RAW + "deltaLog.json"
KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    # CISA's own GitHub mirror, used when cisa.gov refuses cloud runner IPs.
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
EPSS_RECHECK_HOURS = 6

STATE_URL = os.environ.get("STATE_URL", "").strip()
STATE_FILE = os.environ.get("STATE_FILE", "").strip()
OUT_DIR = os.environ.get("OUT_DIR", "_site")
RETAIN_DAYS = int(os.environ.get("RETAIN_DAYS", "14"))
BACKFILL_DAYS = int(os.environ.get("BACKFILL_DAYS", "7"))
MAX_FETCH = int(os.environ.get("MAX_FETCH", "4000"))
WORKERS = int(os.environ.get("WORKERS", "8"))

UA = "cve-watcher/1 (+https://github.com/%s)" % os.environ.get("GITHUB_REPOSITORY", "local")
ID_RE = re.compile(r"^CVE-(\d{4})-(\d{4,})$")
CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
WS_RE = re.compile(r"\s+")
CVSS_KEYS = ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0")
NO_VENDOR = {"", "n/a", "na", "unknown", "unspecified", "[unknown]"}
OPEN_START = {"", "-", "0", "*", "n/a", "unspecified", "0.0", "0.0.0"}


class NotFound(Exception):
    pass


# ---------------------------------------------------------------- helpers

def log(msg: str) -> None:
    print(msg, flush=True)


def http_get(url: str, timeout: int = 60, tries: int = 4) -> bytes:
    """GET with retries on throttling and server errors. 404 raises NotFound."""
    if not url.startswith("https://"):
        raise ValueError("refusing non-https URL: " + url)
    last: Exception | None = None
    for attempt in range(tries):
        wait = 2.0 * (2 ** attempt)
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept-Encoding": "gzip"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read()
            if body[:2] == b"\x1f\x8b":
                body = gzip.decompress(body)
            return body
        except urllib.error.HTTPError as err:
            if err.code == 404:
                raise NotFound(url) from None
            last = err
            if err.code not in (403, 429, 500, 502, 503, 504):
                break
            retry_after = err.headers.get("Retry-After", "") if err.headers else ""
            if retry_after.isdigit():
                wait = float(retry_after)
        except (urllib.error.URLError, TimeoutError, OSError) as err:
            last = err
        if attempt < tries - 1:
            time.sleep(min(wait, 30))
    raise RuntimeError(f"{url}: {last}")


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_dt(value) -> datetime | None:
    """CVE records carry several timestamp styles. Normalise to aware UTC."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    match = re.match(r"^(\d{4}-\d\d-\d\d)(?:[T ](\d\d:\d\d(?::\d\d)?))?(?:\.\d+)?([+-]\d\d:?\d\d)?$", text)
    if not match:
        return None
    day, clock, offset = match.groups()
    clock = clock or "00:00:00"
    if len(clock) == 5:
        clock += ":00"
    offset = offset or "+00:00"
    if ":" not in offset:
        offset = offset[:3] + ":" + offset[3:]
    try:
        return datetime.fromisoformat(f"{day}T{clock}{offset}").astimezone(timezone.utc)
    except ValueError:
        return None


def clean(value, limit: int) -> str:
    """Flatten untrusted text to one line and cap its length."""
    if not isinstance(value, str):
        return ""
    text = WS_RE.sub(" ", CTRL_RE.sub(" ", value)).strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "\u2026"


def as_list(value) -> list:
    return value if isinstance(value, list) else []


def as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def record_url(cve_id: str) -> str:
    year, num = ID_RE.match(cve_id).groups()
    return f"{RAW}{year}/{num[:-3]}xxx/{cve_id}.json"


# ---------------------------------------------------------- CVE parsing

def pick_cvss(metrics) -> list | None:
    """Newest CVSS version present, as [score, version, vector]."""
    for key in CVSS_KEYS:
        for metric in as_list(metrics):
            cvss = as_dict(as_dict(metric).get(key))
            score = cvss.get("baseScore")
            if isinstance(score, (int, float)) and 0 <= score <= 10:
                return [round(float(score), 1), key[5:].replace("_", "."),
                        clean(cvss.get("vectorString"), 120)]
    return None


def format_versions(entry: dict) -> list[str]:
    out = []
    for ver in as_list(entry.get("versions")):
        ver = as_dict(ver)
        start = clean(str(ver.get("version", "")), 60)
        below = clean(str(ver.get("lessThan") or ""), 60)
        through = clean(str(ver.get("lessThanOrEqual") or ""), 60)
        open_start = start.lower() in OPEN_START
        if below:
            text = f"before {below}" if open_start else f"{start} to before {below}"
        elif through:
            text = f"through {through}" if open_start else f"{start} through {through}"
        else:
            text = "version not specified" if open_start else start
        status = ver.get("status", "affected")
        if status == "unaffected":
            text = "not affected: " + text
        elif status == "unknown":
            text += " (status unknown)"
        out.append(text)
    if not out and entry.get("defaultStatus") == "affected":
        out.append("all versions")
    if len(out) > 6:
        out = out[:6] + [f"+{len(out) - 6} more ranges"]
    return out


def parse_affected(containers: list[dict]) -> tuple[list, int]:
    """First container that lists products wins (CNA first, then ADPs)."""
    for container in containers:
        items = []
        for entry in as_list(container.get("affected")):
            entry = as_dict(entry)
            vendor = clean(entry.get("vendor"), 60)
            if vendor.lower() in NO_VENDOR:
                vendor = ""
            product = clean(entry.get("product") or entry.get("packageName"), 80)
            if product.lower() in NO_VENDOR:
                product = ""
            if not vendor and not product:
                continue
            items.append({"v": vendor, "n": product, "ver": format_versions(entry)})
        if items:
            return items[:8], max(0, len(items) - 8)
    return [], 0


def parse_refs(containers: list[dict]) -> list:
    seen, ranked = set(), []
    for container in containers:
        for ref in as_list(container.get("references")):
            ref = as_dict(ref)
            url = ref.get("url")
            if not isinstance(url, str) or len(url) > 300 or url in seen:
                continue
            if not re.match(r"^https?://[^\s<>\"']+$", url):
                continue
            seen.add(url)
            tags = [t for t in as_list(ref.get("tags")) if isinstance(t, str)]
            tag = next((t for t in ("vendor-advisory", "patch", "mitigation", "exploit") if t in tags), "")
            ranked.append((0 if tag in ("vendor-advisory", "patch", "mitigation") else 1, len(ranked), url, tag))
    ranked.sort()
    return [[url, tag] for _, _, url, tag in ranked[:5]]


def parse_record(doc: dict) -> tuple[str | None, dict | None]:
    """Return (id, record). Record is None for rejected or unusable entries."""
    meta = as_dict(doc.get("cveMetadata"))
    cve_id = meta.get("cveId")
    if not isinstance(cve_id, str) or not ID_RE.match(cve_id):
        return None, None
    if meta.get("state") != "PUBLISHED":
        return cve_id, None
    box = as_dict(doc.get("containers"))
    cna = as_dict(box.get("cna"))
    adps = [as_dict(a) for a in as_list(box.get("adp"))]
    published = parse_dt(meta.get("datePublished"))
    updated = parse_dt(meta.get("dateUpdated")) or published
    if not updated:
        return cve_id, None

    rec: dict = {"p": iso(published or updated), "u": iso(updated)}
    source = clean(meta.get("assignerShortName"), 40)
    if source:
        rec["src"] = source
    title = clean(cna.get("title"), 200)
    if title:
        rec["t"] = title
    for desc in as_list(cna.get("descriptions")):
        desc = as_dict(desc)
        if str(desc.get("lang", "en")).lower().startswith("en"):
            rec["d"] = clean(desc.get("value"), 500)
            break

    affected, more = parse_affected([cna] + adps)
    if affected:
        rec["a"] = affected
    if more:
        rec["am"] = more

    cvss = pick_cvss(cna.get("metrics"))
    if cvss:
        rec["cvss"] = cvss + ["CNA"]
    for adp in adps:
        provider = clean(as_dict(adp.get("providerMetadata")).get("shortName"), 30) or "ADP"
        if "cvss" not in rec:
            cvss = pick_cvss(adp.get("metrics"))
            if cvss:
                rec["cvss"] = cvss + [provider]
        # CISA Vulnrichment publishes its SSVC decision points here.
        for metric in as_list(adp.get("metrics")):
            other = as_dict(as_dict(metric).get("other"))
            if other.get("type") != "ssvc":
                continue
            ssvc = {}
            for option in as_list(as_dict(other.get("content")).get("options")):
                for key, val in as_dict(option).items():
                    if key == "Exploitation" and val in ("none", "poc", "active"):
                        ssvc["x"] = val
                    elif key == "Automatable" and val in ("yes", "no"):
                        ssvc["auto"] = val
            if ssvc:
                rec["ssvc"] = ssvc

    for key, field in (("sol", "solutions"), ("wa", "workarounds")):
        parts = [clean(as_dict(x).get("value"), 700) for x in as_list(cna.get(field))]
        text = clean(" ".join(p for p in parts if p), 700)
        if text:
            rec[key] = text

    refs = parse_refs([cna] + adps)
    if refs:
        rec["refs"] = refs
    for problem in as_list(cna.get("problemTypes")):
        for desc in as_list(as_dict(problem).get("descriptions")):
            cwe = as_dict(desc).get("cweId")
            if isinstance(cwe, str) and re.match(r"^CWE-\d+$", cwe):
                rec.setdefault("cwe", cwe)
    return cve_id, rec


def guidance_hash(rec: dict) -> str:
    """Fingerprint of the parts that tell you what is affected and what to do."""
    basis = [rec.get("sol"), rec.get("wa"), rec.get("a"), as_dict(rec.get("kev")).get("act")]
    return hashlib.sha256(json.dumps(basis, sort_keys=True).encode()).hexdigest()[:10]


# ---------------------------------------------------------------- sources

def load_state() -> dict:
    empty = {"meta": {}, "cves": {}}
    raw = None
    if STATE_FILE and os.path.exists(STATE_FILE):
        with open(STATE_FILE, "rb") as handle:
            raw = handle.read()
    elif STATE_URL:
        try:
            # Any failure other than 404 stops the run, so a transient outage
            # can never replace good data with an empty file.
            raw = http_get(f"{STATE_URL}?t={int(time.time())}", timeout=120)
        except NotFound:
            log("No previous data file found. Starting fresh.")
            return empty
    if raw is None:
        return empty
    state = json.loads(raw)
    if not isinstance(state, dict) or not isinstance(state.get("cves"), dict):
        raise RuntimeError("previous data file has an unexpected shape")
    state.setdefault("meta", {})
    return state


def fetch_delta_ids(cursor: datetime | None, now: datetime) -> tuple[dict, datetime | None]:
    """IDs changed since the cursor, mapped to their newest update time."""
    entries = json.loads(http_get(DELTA_LOG_URL, timeout=180))
    since = cursor or (now - timedelta(days=BACKFILL_DAYS))
    floor = now - timedelta(days=RETAIN_DAYS)
    changed: dict[str, datetime] = {}
    newest = cursor
    for entry in as_list(entries):
        entry = as_dict(entry)
        fetched = parse_dt(entry.get("fetchTime"))
        if not fetched or fetched <= since:
            continue
        if newest is None or fetched > newest:
            newest = fetched
        for item in as_list(entry.get("new")) + as_list(entry.get("updated")):
            item = as_dict(item)
            cve_id = item.get("cveId")
            if not isinstance(cve_id, str) or not ID_RE.match(cve_id):
                continue
            updated = parse_dt(item.get("dateUpdated")) or fetched
            if updated < floor:
                continue
            if cve_id not in changed or updated > changed[cve_id]:
                changed[cve_id] = updated
    return changed, newest


def fetch_kev() -> tuple[dict, str]:
    last: Exception | None = None
    for url in KEV_URLS:
        try:
            data = json.loads(http_get(url, tries=2))
            entries = {}
            for item in as_list(data.get("vulnerabilities")):
                item = as_dict(item)
                cve_id = item.get("cveID")
                if isinstance(cve_id, str) and ID_RE.match(cve_id):
                    entries[cve_id] = item
            if entries:
                where = "cisa.gov" if "cisa.gov" in url else "CISA GitHub mirror"
                return entries, f"catalog {clean(str(data.get('catalogVersion', '')), 20)} via {where}"
        except Exception as err:  # try the next URL
            last = err
    raise RuntimeError(f"KEV unavailable: {last}")


def kev_fields(item: dict) -> dict:
    out = {"a": clean(item.get("dateAdded"), 10), "act": clean(item.get("requiredAction"), 500)}
    due = clean(item.get("dueDate"), 10)
    if due:
        out["due"] = due
    if str(item.get("knownRansomwareCampaignUse", "")).lower() == "known":
        out["r"] = 1
    return out


def fetch_epss() -> tuple[dict, str]:
    text = http_get(EPSS_URL, timeout=180).decode("utf-8", "replace")
    scores, date = {}, ""
    for line in text.splitlines():
        if line.startswith("#"):
            match = re.search(r"score_date:([0-9T:\-+Z]+)", line)
            date = match.group(1)[:10] if match else ""
            continue
        parts = line.split(",")
        if len(parts) >= 3 and parts[0].startswith("CVE-"):
            try:
                scores[parts[0]] = [round(float(parts[1]), 4), round(float(parts[2]), 3)]
            except ValueError:
                pass
    if len(scores) < 1000:
        raise RuntimeError("EPSS file looked empty")
    return scores, date


def fetch_record(cve_id: str):
    try:
        return cve_id, "ok", json.loads(http_get(record_url(cve_id), timeout=30, tries=3))
    except NotFound:
        return cve_id, "missing", None
    except Exception as err:
        return cve_id, "error", str(err)


# ------------------------------------------------------------------- main

def main() -> int:
    now = datetime.now(timezone.utc)
    now_iso = iso(now)
    state = load_state()
    meta, cves = state["meta"], state["cves"]
    previous_sources = {s.get("name"): s for s in as_list(meta.get("sources")) if isinstance(s, dict)}
    sources = []

    def report(name: str, ok: bool, note: str) -> None:
        last_ok = now_iso if ok else as_dict(previous_sources.get(name)).get("at", "")
        sources.append({"name": name, "ok": ok, "at": last_ok, "note": clean(note, 160)})
        log(f"[{'ok' if ok else 'FAILED'}] {name}: {note}")

    # 1. What changed in the CVE list since the last run.
    cursor = parse_dt(meta.get("cursor"))
    pending = [c for c in as_list(meta.get("pending")) if isinstance(c, str) and ID_RE.match(c)]
    changed: dict[str, datetime] = {}
    cve_list_ok = True
    try:
        changed, cursor = fetch_delta_ids(cursor, now)
    except Exception as err:
        cve_list_ok = False
        report("CVE Program", False, str(err))

    # 2. KEV catalog. Recently added entries are fetched even if the CVE itself is old.
    kev: dict | None = None
    try:
        kev, kev_note = fetch_kev()
        report("CISA KEV", True, f"{len(kev)} entries, {kev_note}")
    except Exception as err:
        report("CISA KEV", False, str(err))
    cutoff = now - timedelta(days=RETAIN_DAYS)
    kev_recent = []
    if kev:
        for cve_id, item in kev.items():
            added = parse_dt(item.get("dateAdded"))
            if added and added >= cutoff and cve_id not in cves:
                kev_recent.append(cve_id)

    # 3. Decide what to download. Newest first, capped, and the rest waits.
    queue: list[str] = list(dict.fromkeys(kev_recent))
    queued = set(queue)
    for cve_id, updated in sorted(changed.items(), key=lambda kv: kv[1], reverse=True):
        have = parse_dt(as_dict(cves.get(cve_id)).get("u"))
        if cve_id in queued or (have and have >= updated.replace(microsecond=0)):
            continue
        queue.append(cve_id)
        queued.add(cve_id)
    for cve_id in pending:
        if cve_id not in queued:
            queue.append(cve_id)
            queued.add(cve_id)
    todo, pending = queue[:MAX_FETCH], queue[MAX_FETCH:]

    added = updated_n = removed = failed = 0
    if todo:
        with cf.ThreadPoolExecutor(max_workers=WORKERS) as pool:
            for cve_id, status, payload in pool.map(fetch_record, todo):
                if status == "error":
                    failed += 1
                    pending.append(cve_id)
                    continue
                rec = None
                if status == "ok" and isinstance(payload, dict):
                    parsed_id, rec = parse_record(payload)
                    if parsed_id != cve_id:
                        rec = None
                if rec is None:  # rejected, withdrawn, or unreadable
                    removed += 1 if cves.pop(cve_id, None) else 0
                    continue
                old = cves.get(cve_id)
                if old:
                    for keep in ("gh", "gc", "epss", "kev"):
                        if keep in old:
                            rec[keep] = old[keep]
                    updated_n += 1
                else:
                    added += 1
                cves[cve_id] = rec
    if cve_list_ok:
        note = f"{added} new, {updated_n} updated, {removed} withdrawn"
        if pending:
            note += f", {len(pending)} queued for the next run"
        if failed:
            note += f", {failed} download errors"
        report("CVE Program", failed == 0 or failed < len(todo), note)

    # 4. Apply KEV to every tracked CVE.
    if kev is not None:
        for cve_id, rec in cves.items():
            if cve_id in kev:
                rec["kev"] = kev_fields(kev[cve_id])
            else:
                rec.pop("kev", None)

    # 5. EPSS, refreshed a few times a day (the model itself updates daily).
    checked = parse_dt(meta.get("epss_checked"))
    if not checked or now - checked >= timedelta(hours=EPSS_RECHECK_HOURS):
        try:
            scores, epss_date = fetch_epss()
            for cve_id, rec in cves.items():
                if cve_id in scores:
                    rec["epss"] = scores[cve_id]
            meta["epss_checked"], meta["epss_date"] = now_iso, epss_date
            report("FIRST EPSS", True, f"scores dated {epss_date or 'unknown'}")
        except Exception as err:
            report("FIRST EPSS", False, str(err))
    else:
        prior = as_dict(previous_sources.get("FIRST EPSS"))
        sources.append({"name": "FIRST EPSS", "ok": prior.get("ok", True), "at": prior.get("at", ""),
                        "note": prior.get("note", f"scores dated {meta.get('epss_date', 'unknown')}")})

    # 6. Flag CVEs whose affected list or fix guidance changed since we last saw them.
    for rec in cves.values():
        digest = guidance_hash(rec)
        if "gh" in rec and rec["gh"] != digest:
            rec["gc"] = now_iso
        rec["gh"] = digest

    # 7. Drop anything that has been quiet for longer than the retention window.
    def last_activity(rec: dict) -> datetime:
        stamps = [parse_dt(rec.get("u")), parse_dt(rec.get("p")), parse_dt(rec.get("gc")),
                  parse_dt(as_dict(rec.get("kev")).get("a"))]
        return max((s for s in stamps if s), default=cutoff)

    for cve_id in [c for c, r in cves.items() if last_activity(r) < cutoff]:
        del cves[cve_id]

    meta.update({
        "built": now_iso,
        "cursor": iso(cursor) if cursor else "",
        "pending": pending,
        "retain_days": RETAIN_DAYS,
        "count": len(cves),
        "exploited": sum(1 for r in cves.values() if "kev" in r),
        "sources": sources,
    })
    out = os.path.join(OUT_DIR, "data")
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "cves.json"), "w", encoding="utf-8") as handle:
        json.dump({"meta": meta, "cves": cves}, handle, separators=(",", ":"), ensure_ascii=False)
    status = {k: v for k, v in meta.items() if k != "pending"}
    status["pending"] = len(pending)
    with open(os.path.join(out, "status.json"), "w", encoding="utf-8") as handle:
        json.dump(status, handle, separators=(",", ":"))

    size_mb = os.path.getsize(os.path.join(out, "cves.json")) / 1e6
    log(f"Tracking {len(cves)} CVEs ({meta['exploited']} in KEV), data file {size_mb:.1f} MB")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(f"Tracking **{len(cves)}** CVEs, {size_mb:.1f} MB\n\n")
            for src in sources:
                handle.write(f"- {'OK' if src['ok'] else 'FAILED'} {src['name']}: {src['note']}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
