# CVE Watcher

A static page that lists new and changed CVEs, filtered to the vendors you
run and a minimum severity. A scheduled GitHub Action rebuilds the data every
15 minutes and deploys it to GitHub Pages. There is no server, no database
and no third-party dependency.

## What it costs

Nothing, as long as the repository is public. GitHub does not meter standard
runners on public repositories, and Pages is free for public repositories.
A private repository would use more than the free monthly allowance at this
schedule, and Pages for private repositories needs a paid plan.

Public is safe here. The repository holds only this code, and the data is
already public. Your watchlist never touches the repository or the network:
it is stored in your browser's local storage.

## Setup

1. Create a new public repository and push these files to `main`.
2. Settings > Pages > Build and deployment > Source: **GitHub Actions**.
3. Actions tab > **Update CVE Watcher** > **Run workflow**.
4. Open `https://<owner>.github.io/<repo>/`.

The first run loads up to 4,000 records. The seven-day backfill finishes
over the next few runs (wait an hour, or run the workflow by hand a few
times). The page shows how many records are still queued.

## Custom domain (cvewatcher.net)

1. At your domain registrar, add four A records for `cvewatcher.net` pointing
   to GitHub Pages: `185.199.108.153`, `185.199.109.153`, `185.199.110.153`
   and `185.199.111.153`. Add a CNAME record for `www` pointing to
   `<owner>.github.io`.
2. Settings > Pages > Custom domain: enter `cvewatcher.net` and save. Once
   the DNS check passes, tick **Enforce HTTPS**.
3. Settings > Secrets and variables > Actions > Variables > New repository
   variable: name `SITE_URL`, value `https://cvewatcher.net`. This tells the
   builder where to find its previous data file.

Check the A record addresses against GitHub's Pages documentation before
saving them, in case they have changed.

## How it works

```
.github/workflows/update.yml     schedule, build, deploy
.github/workflows/keepalive.yml  stops GitHub disabling the schedule
scripts/build.py                 fetches sources, writes data/cves.json
site/                            index.html, app.js, style.css
tests/test_build.py              offline tests for the builder
```

Each run:

1. Downloads `data/cves.json` from the live site. That file is the state.
2. Reads the CVE Program's change log and downloads every record that
   changed since the last run.
3. Loads the CISA KEV catalog and, every six hours, the EPSS scores.
4. Flags any CVE whose affected products or fix guidance changed.
5. Drops CVEs with no activity in the last 14 days and deploys.

If the previous data file cannot be read for any reason other than "not
found", the run stops without deploying, so an outage cannot wipe the list.
If one source fails, the others still update and the page header shows which
one failed.

## Sources in this version

| Source | Provides |
| --- | --- |
| CVE Program (cvelistV5) | Records, affected products and versions, CVSS, fixes, workarounds, references |
| CISA Vulnrichment (inside the CVE record) | CVSS where the submitter gave none, exploitation assessment |
| CISA KEV | Known exploited status, required action, deadline |
| FIRST EPSS | Probability of exploitation in the next 30 days |

Not included yet: NVD, GitHub Advisory Database, OSV, and vendor feeds such
as MSRC.

## Settings

Edit the `env` block in `.github/workflows/update.yml`.

| Name | Default | Meaning |
| --- | --- | --- |
| `RETAIN_DAYS` | 14 | How long a CVE stays listed after its last change |
| `BACKFILL_DAYS` | 7 | How far back a fresh start reaches |
| `MAX_FETCH` | 4000 | Most records downloaded in one run |

The data file grows with `RETAIN_DAYS`. A heavy day (Patch Tuesday) is about
6,000 changed CVEs and 7 MB before compression. Pages serves it compressed
at roughly a fifth of that.

## Limits to know about

- GitHub's schedule is best effort. Runs can start late or be skipped.
  The page warns when its data is more than an hour old.
- Affected versions and fix text are whatever the submitter put in the CVE
  record. Some records have precise ranges, some have nothing.
- Watchlist matching is by name. Vendors are not consistent ("Ubiquiti",
  "Ubiquiti Inc", "UniFi"), so add product names as well as vendor names.

## Running locally

```
python3 -m unittest discover tests
OUT_DIR=_site BACKFILL_DAYS=1 MAX_FETCH=500 python3 scripts/build.py
cp -r site/. _site/ && python3 -m http.server -d _site 8000
```
