# IOC Watcher

Daily threat-intel collector with a **human-in-the-loop email approval** step.
New IOCs and research are matched to pages in an Obsidian threat-intel vault, sent to you in one daily review email, and only written to the vault after you hit **Approve**.

```
 SOURCES (daily)                    DETECT (GitHub Action)                    DAILY EMAIL (Gmail SMTP)
 abuse.ch · blocklists · KEV   ──▶  fetch → extract → classify ──▶ pending/ ──▶  one digest, a signed link per proposal
 30 research blogs · IOC repos      (mapping.yml → vault page)                    + "review all" batch links
                                                                                         │ open link → review page
                                                                                         ▼
 OBSIDIAN VAULT (laptop)  ◀── vault_sync.py ◀── approved/ ◀── APPLY (GitHub Action) ◀── Cloudflare Worker
 page.md "## IOC Watcher"      every 15 min      archive/denied/   repository_dispatch     [✅ Approve] [❌ Deny] [📝 Edit]
                                                                                          (HMAC-signed links; only a
                                                                                           button press (POST) acts)
```

## What goes where

| What | Routed to (vault-relative) |
|---|---|
| IOCs attributed to a family/actor you have a page for (ThreatFox, MalwareBazaar, Feodo, SSLBL, URLhaus tags, TweetFeed tags, OTX pulses) | that page, e.g. `Threat Intel/Malware Families/Infostealers/Vidar.md` |
| Research blog posts / IOC-repo files that mention one of your pages | that page → `### Recent Reporting` (+ IOCs pulled from the post, assigned to the best-matching page) |
| Every new research post (DFIR Report, ReliaQuest, Unit 42, Huntress, Talos, …) | `Threat Intel/Intel Feed/YYYY-MM-DD.md` (daily digest) |
| IPs seen in ≥2 independent reputation lists the same day; new Spamhaus DROP ranges; VXVault | `Threat Intel/Raw Threat Intel/BAD IPS.md` |
| Phishing / malware-download / C2-panel domains (OpenPhish, PhishTank, VXVault, CyberCrime Tracker) | `Threat Intel/Raw Threat Intel/BAD DOMAINS.md` |
| Unattributed hashes / SSL cert fingerprints | `Threat Intel/Raw Threat Intel/BAD HASHES.md` |
| New CISA KEV entries | `Vulnerability Management/CISA KEV.md` |

Everything is appended under a single `## IOC Watcher` section at the bottom of the page (sub-headings per type), de-duplicated against what the page already contains. Existing content is never modified.

Volume is capped so a review page stays readable on a phone (`config/settings.yml`): 75 items per page per day, 60 per raw bucket (max 20 from any one feed), 150 per article. IOCs are never re-proposed within 180 days.

## IOC repos (private)

Every approved IOC is also published to one of three private repos, organized by group:

| Repo | Holds |
|---|---|
| [`ioc-hashes`](https://github.com/RyanPendergast12/ioc-hashes) | `sha256.txt` · `sha1.txt` · `md5.txt` · `ssl-sha1.txt` |
| [`ioc-domains`](https://github.com/RyanPendergast12/ioc-domains) | `domains.txt` · `onion.txt` |
| [`ioc-ips`](https://github.com/RyanPendergast12/ioc-ips) | `ips.txt` · `cidrs.txt` |

```
threat-actors/apt/<actor>/        threat-actors/cybercrime/<actor>/      ransomware/<group>/
malware/<category>/<family>/      malware/unclassified/<family>/         tools/<category>/<tool>/
techniques/<technique>/           cves/<CVE-ID>/                         products/<vendor>/<product>/
unattributed/<phishing|c2-panels|botnet-c2|reputation-consensus|hijacked-ranges|…>/
all/<type>.txt   (everything — point a blocklist / SIEM reference list here)      index.csv   (metadata)
```
An IOC from a report that mentions CVEs is also filed under `cves/<CVE>/` and, using CISA KEV, under `products/<vendor>/<product>/`.
Publishing runs in the apply workflow (needs the `IOC_REPOS_TOKEN` secret), and every detect run does an idempotent catch-up.

## Vault curator (laptop, nightly)

`curator/` runs headless Claude Code on the laptop at 02:30. It never writes to the vault itself: each job produces a **proposal**.

| Job | What it does | Output on approve |
|---|---|---|
| Writeup refresh | Pages with newly approved intel first, then stubs (< 150 words), then pages untouched for 90 days. Researches what's new and rewrites the page in your house style (threat-intel-writeup skill). | page updated |
| Coverage gaps | Takes an actor's ATT&CK techniques from its writeup and checks them against `mitre_techniques` in `Detection/All Da Rules`. Lists covered, partial and gap techniques, with detection ideas and quick wins. | `Detection/Threat Coverage/<Actor>.md` + index `Detection/00 - Threat Coverage Gaps.md` |
| Missing pages | Families that keep appearing in feeds with no vault page | new profile page |
| Hygiene (weekly, no LLM) | Broken wikilinks (auto-fix one-off typos, suggest file renames), stubs, profiles with no ATT&CK IDs | link fixes applied |
| Detection ideas | Ranks ATT&CK techniques cited by your tracked actor/malware pages that **no active rule covers exactly** (shared by most actors first), then drafts a detection-idea note: each actor's actual procedure, telemetry needed, Sigma + KQL sketch, false positives, Atomic Red Team test, and which related rule could be extended instead. | `Detection/Detection Ideas/<T####> - Detection Idea.md` |
| Weekly threat brief (Mondays) | Reads the week's Intel Feed digests, every page that received approved intel, new KEV entries and the top technique gaps; writes TL;DR, top stories, actor activity, vulns, detection takeaways, pages needing a refresh. | `Threat Intel/Weekly Briefs/YYYY-Www.md` |
| Cross-linker (weekly, no LLM) | First plain-text mention of another profile page (title or distinctive alias) on each Threat Intel page → `[[wikilink]]`. Skips code, links, headings, frontmatter and the IOC Watcher section. | links added |

All proposals from one night arrive in **one email**.

**Review flow:** each proposal gets a note in `Curator Inbox/` (summary + diff) plus an editable `Curator Inbox/proposed/<id>.md`, and a review email with **only the summary**.
Edit the proposed note if you like, then hit Approve. The laptop picks up the click within 15 minutes and writes *your edited version* to the vault.
If the page changed after the proposal was made, nothing is overwritten; the page is re-queued.
Curator decisions travel email link → Worker (KV) → laptop, never through GitHub, so vault and detection content stays off GitHub.

```powershell
python -m curator.run --plan                          # what tonight's run would pick
python -m curator.run --job writeup --target "Threat Intel/Threat Actors → APT + Nation-State/APT29.md"
python -m curator.run --job detection --target T1657   # draft a detection idea for one technique
python -m curator.run --job brief                     # this week's threat brief now
python -m curator.run --decide <id> approve           # approve locally without email
powershell -ExecutionPolicy Bypass -File curator\install_task.ps1
```
Local config `%LOCALAPPDATA%\ioc-watcher\curator.env`:
```
SMTP_USER=you@gmail.com
SMTP_PASS=<Google app password>
EMAIL_TO=you@gmail.com
WORKER_URL=https://ioc-watcher-review.<you>.workers.dev
LINK_SECRET=<same value as the GitHub + Worker secret>
CURATOR_SECRET=<same value as the Worker secret>
```
Knobs: `config/curator.yml`.

## Repo layout

```
config/sources.yml      every source (enable/disable, URLs) — dead/unsupported feeds documented at the top
config/settings.yml     caps, consensus threshold, look-back windows
config/aliases.yml      hand-curated vendor aliases → vault page titles (APT29 = Midnight Blizzard, …)
config/mapping.yml      GENERATED by tools/build_mapping.py from vault file names
watcher/                detect.py · notify.py (daily email) · mailer.py · apply.py · sources.py · classify.py · iocs.py
worker/                 Cloudflare Worker = review pages behind the email links
sync/vault_sync.py      laptop-side writer (Task Scheduler)
pending/ approved/ archive/denied/   proposal store
state/state.json        seen-IOC tracker + per-source cursors;  state/last_run.md = last run's source health
```

## Setup

### 1. API keys (GitHub → repo Settings → Secrets and variables → Actions)

| Secret | Needed for | Where |
|---|---|---|
| `ABUSECH_AUTH_KEY` | ThreatFox, MalwareBazaar, URLhaus | free — https://auth.abuse.ch |
| `OTX_API_KEY` | AlienVault OTX (optional) | otx.alienvault.com → Settings |
| `ABUSEIPDB_API_KEY` | AbuseIPDB blacklist (optional) | abuseipdb.com → API |
| `SMTP_USER` / `SMTP_PASS` | sending the review email | Gmail address + app password (step 2) |
| `EMAIL_TO` | where reviews go (default `SMTP_USER`) | your address |
| `WORKER_URL` | base of the review links | step 3 |
| `LINK_SECRET` | signs the review links | any long random string — same value as the Worker secret |
| `IOC_REPOS_TOKEN` | publishing to ioc-hashes / ioc-domains / ioc-ips | fine-grained PAT: those 3 repos, Contents read/write |

Sources without their key are skipped (shown in the run summary), everything else still runs.
Set secrets without pasting them anywhere: `gh secret set NAME` prompts for the value.

### 2. Email (Gmail)
Google Account → Security → 2-Step Verification on → **App passwords** → create one named `ioc-watcher` → that 16-char value is `SMTP_PASS`.
Any other SMTP account works too: add secrets `SMTP_HOST` / `SMTP_PORT` (465 = TLS, 587 = STARTTLS) and pass them in the workflows.

### 3. Cloudflare Worker (review pages)
```powershell
cd worker
npx wrangler login
npx wrangler kv namespace create CURATOR          # paste the printed id into wrangler.toml
npx wrangler secret put LINK_SECRET               # same value as the GitHub secret
npx wrangler secret put CURATOR_SECRET            # any long random string (also goes in curator.env)
npx wrangler secret put GITHUB_TOKEN              # fine-grained PAT: only ioc-watcher, Contents read/write
npx wrangler deploy                               # prints https://ioc-watcher-review.<you>.workers.dev → GitHub secret WORKER_URL
```

### 4. Laptop vault sync
```powershell
git clone https://github.com/RyanPendergast12/ioc-watcher C:\Users\Ryanp\ioc-watcher   # already done
pip install -r requirements.txt
python tools\build_mapping.py           # re-run whenever you add/rename a vault page, then commit mapping.yml
powershell -ExecutionPolicy Bypass -File sync\install_task.ps1
```
Log: `%LOCALAPPDATA%\ioc-watcher\sync.log`. Manual run / preview: `python sync\vault_sync.py --dry-run`.

### 5. First run
Actions → **ioc-watcher-detect** → Run workflow. The first run is a bootstrap: it only looks back 3 days (7 for KEV) and baselines Spamhaus DROP, so you get a manageable first batch. After that it runs daily at 11:17 UTC.

## Using it
* The digest arrives after each daily detect run (only new proposals). Actions → ioc-watcher-detect → *resend_all* re-sends the whole backlog.
* **Approve**: proposal → `approved/`; within ~15 min the laptop task appends it to the page.
* **Deny**: proposal → `archive/denied/`; IOCs stay in the seen-list so they are not re-proposed.
* **Approve all / Deny all** on a batch page decides every still-pending proposal in it.
* **Edit**: opens a form with *Remove* / *Add* boxes (one IOC per line, defanged OK) → approves the edited set.

## Local testing
```powershell
python -m watcher.detect --dry-run                 # writes ./dry-run/*.json, touches nothing else
python -m watcher.detect --dry-run --only threatfox,"The DFIR Report"
python sync\vault_sync.py --dry-run --no-pull
```

## Notes
* Only vault **file names** are published here (via `mapping.yml`). Page content never leaves the laptop. Because this repo is public, proposals and approved IOCs are visible to anyone. They all come from public OSINT, but switch the repo to private if that matters to you.
* Blogs that refuse automated clients (Sophos, Trellix) are disabled rather than worked around.
