"""Offline checks for scripts/build.py. Run with: python3 -m unittest discover tests"""
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("build", os.path.join(HERE, "..", "scripts", "build.py"))
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)

NOW = datetime.now(timezone.utc)


def record(cve_id, updated, solution=None, state="PUBLISHED"):
    cna = {
        "title": "Test <script>alert(1)</script>",
        "descriptions": [{"lang": "en", "value": "A   test\x00 flaw."}],
        "affected": [{"vendor": "Acme", "product": "Widget",
                      "versions": [{"version": "1.0", "lessThan": "1.4", "status": "affected"},
                                   {"version": "0", "lessThanOrEqual": "0.9", "status": "affected"},
                                   {"version": "-", "status": "affected"}]}],
        "metrics": [{"cvssV3_1": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N"}},
                    {"cvssV4_0": {"baseScore": 9.3, "vectorString": "CVSS:4.0/AV:N"}}],
        "references": [{"url": "javascript:alert(1)"}, {"url": "https://example.com/a", "tags": ["patch"]}],
    }
    if solution:
        cna["solutions"] = [{"value": solution}]
    return {"cveMetadata": {"cveId": cve_id, "state": state, "datePublished": build.iso(updated),
                            "dateUpdated": build.iso(updated), "assignerShortName": "acme"},
            "containers": {"cna": cna, "adp": [{"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": [
                {"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "active"}, {"Automatable": "yes"}]}}}]}]}}


class FakeWeb:
    """Stands in for http_get so the pipeline runs without a network."""

    def __init__(self):
        self.records, self.delta, self.epss_ok = {}, [], True
        # An empty catalog counts as a failed fetch, so start with one unrelated entry.
        self.kev = [{"cveID": "CVE-2019-0001", "dateAdded": "2021-11-03", "requiredAction": "Patch"}]

    def __call__(self, url, timeout=60, tries=4):
        if url == build.DELTA_LOG_URL:
            return json.dumps(self.delta).encode()
        if url in build.KEV_URLS:
            return json.dumps({"catalogVersion": "t", "vulnerabilities": self.kev}).encode()
        if url == build.EPSS_URL:
            if not self.epss_ok:
                raise RuntimeError("epss down")
            lines = ["#model_version:v1,score_date:2026-12-09T00:00:00Z", "cve,epss,percentile"]
            lines += [f"CVE-2026-{n},0.5,0.9" for n in range(1000, 2100)]
            return "\n".join(lines).encode()
        for cve_id, doc in self.records.items():
            if url == build.record_url(cve_id):
                return json.dumps(doc).encode()
        raise build.NotFound(url)

    def change(self, cve_id, doc, when):
        self.records[cve_id] = doc
        self.delta.insert(0, {"fetchTime": build.iso(when), "new": [], "error": [],
                              "updated": [{"cveId": cve_id, "dateUpdated": doc["cveMetadata"]["dateUpdated"]}]})


class PipelineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.web = FakeWeb()
        build.http_get = self.web
        build.OUT_DIR = self.tmp.name
        build.STATE_URL = ""
        build.STATE_FILE = os.path.join(self.tmp.name, "data", "cves.json")

    def tearDown(self):
        self.tmp.cleanup()

    def run_build(self):
        self.assertEqual(build.main(), 0)
        with open(build.STATE_FILE, encoding="utf-8") as handle:
            return json.load(handle)

    def test_parse_and_format(self):
        cve_id, rec = build.parse_record(record("CVE-2026-1000", NOW))
        self.assertEqual(cve_id, "CVE-2026-1000")
        self.assertEqual(rec["cvss"][:2], [9.3, "4.0"])          # newest CVSS version wins
        self.assertEqual(rec["a"][0]["ver"], ["1.0 to before 1.4", "through 0.9", "version not specified"])
        self.assertEqual(rec["refs"], [["https://example.com/a", "patch"]])  # javascript: link dropped
        self.assertEqual(rec["d"], "A test flaw.")
        self.assertEqual(rec["ssvc"], {"x": "active", "auto": "yes"})
        self.assertEqual(build.record_url("CVE-2026-122040").split("/")[-2], "122xxx")
        self.assertEqual(build.record_url("CVE-2020-0001").split("/")[-2], "0xxx")

    def test_dates(self):
        for text in ("2026-12-10T03:26:27.534Z", "2026-12-10T03:26:27", "2026-12-09T20:26:27-07:00", "2026-12-10"):
            self.assertIsNotNone(build.parse_dt(text), text)
        self.assertEqual(build.iso(build.parse_dt("2026-12-09T20:26:27-07:00")), "2026-12-10T03:26:27Z")
        self.assertIsNone(build.parse_dt("not a date"))

    def test_full_cycle(self):
        t0 = NOW - timedelta(hours=3)
        self.web.change("CVE-2026-1000", record("CVE-2026-1000", t0), t0)
        self.web.change("CVE-2026-1001", record("CVE-2026-1001", t0), t0)
        data = self.run_build()
        self.assertEqual(set(data["cves"]), {"CVE-2026-1000", "CVE-2026-1001"})
        self.assertEqual(data["cves"]["CVE-2026-1000"]["epss"], [0.5, 0.9])
        self.assertNotIn("gc", data["cves"]["CVE-2026-1000"])
        self.assertTrue(all(s["ok"] for s in data["meta"]["sources"]))

        # Nothing changed upstream: nothing is re-downloaded and nothing is flagged.
        self.web.records.clear()
        data = self.run_build()
        self.assertEqual(len(data["cves"]), 2)
        self.assertNotIn("gc", data["cves"]["CVE-2026-1000"])

        # A fix appears on one CVE, the other lands in KEV, and EPSS goes down.
        t1 = NOW - timedelta(minutes=5)
        self.web.change("CVE-2026-1000", record("CVE-2026-1000", t1, solution="Upgrade to 1.4"), t1)
        self.web.kev += [{"cveID": "CVE-2026-1001", "dateAdded": NOW.strftime("%Y-%m-%d"),
                         "requiredAction": "Patch now", "dueDate": "2026-12-31", "knownRansomwareCampaignUse": "Known"}]
        self.web.epss_ok = False
        data = self.run_build()
        fixed, exploited = data["cves"]["CVE-2026-1000"], data["cves"]["CVE-2026-1001"]
        self.assertEqual(fixed["sol"], "Upgrade to 1.4")
        self.assertIn("gc", fixed)
        self.assertEqual(fixed["epss"], [0.5, 0.9])               # kept through the update
        self.assertEqual(exploited["kev"]["act"], "Patch now")
        self.assertEqual(exploited["kev"]["r"], 1)
        self.assertIn("gc", exploited)

        # A rejected CVE disappears.
        t2 = NOW - timedelta(minutes=1)
        self.web.change("CVE-2026-1000", record("CVE-2026-1000", t2, state="REJECTED"), t2)
        data = self.run_build()
        self.assertNotIn("CVE-2026-1000", data["cves"])

    def test_cap_queues_the_rest_and_old_entries_expire(self):
        build.MAX_FETCH = 1
        try:
            t0 = NOW - timedelta(hours=1)
            self.web.change("CVE-2026-1000", record("CVE-2026-1000", t0), t0)
            self.web.change("CVE-2026-1001", record("CVE-2026-1001", t0), t0)
            data = self.run_build()
            self.assertEqual(len(data["cves"]), 1)
            self.assertEqual(len(data["meta"]["pending"]), 1)
            data = self.run_build()
            self.assertEqual(len(data["cves"]), 2)
            self.assertEqual(data["meta"]["pending"], [])
        finally:
            build.MAX_FETCH = 4000
        # Age one record past the retention window.
        old = build.iso(NOW - timedelta(days=build.RETAIN_DAYS + 2))
        data["cves"]["CVE-2026-1000"].update({"p": old, "u": old})
        with open(build.STATE_FILE, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        data = self.run_build()
        self.assertEqual(set(data["cves"]), {"CVE-2026-1001"})

    def test_state_outage_stops_the_run(self):
        build.STATE_FILE = ""
        build.STATE_URL = "https://example.invalid/data/cves.json"

        def broken(url, timeout=60, tries=4):
            raise RuntimeError("503")
        build.http_get = broken
        with self.assertRaises(RuntimeError):
            build.main()


if __name__ == "__main__":
    unittest.main()
