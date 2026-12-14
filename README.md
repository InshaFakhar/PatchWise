# PatchWise

**An AI-Assisted Vulnerability Management and Prioritization System**

Final Year Project, Department of Computer Science, Faculty of Computing & IT, University of Gujrat.
Team: Insha Fakhar, Anza Imtiaz, Rayyan Akram. Supervisor: Dr. Umar Shaoib.

> **Status (December 2026):** the core pipeline (import, matching, ranking, explanation, analyst review, export, login and web interface) is implemented and covered by automated tests. A real LLM provider, PDF export, an interactive what-if screen and cloud deployment are **not** done yet. See [Feature status](#feature-status) for the full, honest list.

## What PatchWise is

A sandbox-friendly tool that ranks **known** vulnerabilities for patching. It matches a **synthetic asset inventory** and its software lists (SBOMs) against **public signals** (CVE data from NVD, the CISA KEV list and EPSS scores). A **deterministic** engine calculates the ranking. An explanation layer only **describes** the result. A human analyst can **Accept, Bump or Defer** each item, and the prioritized shortlist can be exported.

```
Asset inventory (CSV) + SBOMs (JSON) + NVD / CISA KEV / EPSS
        -> Import and validation -> SQLite database
        -> Matching (software <-> CVE, with a confidence level)
        -> Deterministic ranking (score 0-100)
        -> Explanation (never changes a score)
        -> Analyst review: Accept / Bump / Defer (audit history kept)
        -> Export (CSV / Markdown) and web dashboard
```

## What PatchWise is NOT

- Not a vulnerability scanner. It discovers nothing and does not scan computers or networks.
- It does not install patches. It only suggests what to look at first.
- Not an LLM-based ranker. An LLM (when connected) may only explain; it never calculates or invents scores.
- It uses synthetic and public data only.

## Feature status

Status is based on code that exists in this repository and is exercised by the automated tests (`python -m pytest`). Nothing here is marked implemented because of a folder name.

### 1. Implemented

| Area | What exists | Code |
|---|---|---|
| Asset inventory import | CSV import with validation (required columns, allowed criticality / exposure / environment values), per-row error report | `patchwise/ingest/inventory.py` |
| SBOM import | CycloneDX JSON per asset, components stored with versions | `patchwise/ingest/sbom.py` |
| Public data loading | NVD CVE JSON, CISA KEV JSON and EPSS CSV loaders with validation and a fetch log | `patchwise/ingest/nvd.py`, `kev.py`, `epss.py`, `fetch_log.py` |
| Public data download tool | Command that downloads NVD / KEV / EPSS data for a list of CVEs (needs internet) | `patchwise/ingest/fetch_public.py` |
| Matching | Software-to-CVE matching with version-range checks and four confidence levels: confirmed, probable, uncertain, insufficient_data | `patchwise/matching/matcher.py`, `versions.py` |
| Deterministic ranking | Score from 5 factors (CVSS, EPSS, KEV, asset criticality, asset exposure), weights in a config file, unknown factors flagged, CVSS-only baseline for comparison | `patchwise/ranking/scoring.py`, `config/scoring_config.toml` |
| Ranking stability checks | Kendall tau, top-k agreement and a +/-50% weight sensitivity report, shown on the Ranking page | `patchwise/ranking/analysis.py` |
| Template explanation | Plain-language explanation built only from stored numbers; works offline | `patchwise/explain/template.py` |
| Explanation safety check | Validator rejects an explanation that quotes a number that is not a stored value, names a different CVE, skips one of the five factors, or claims ransomware use the data does not show; it then falls back to the template | `patchwise/explain/validator.py`, `adapter.py` |
| Analyst review (human in the loop) | Accept / Bump / Defer with a reason, review queue, full audit history with the analyst name | `patchwise/review/` |
| Export | Review queue as CSV and Markdown; filtered findings as CSV (spreadsheet-formula safe) | `patchwise/export/reports.py`, `services.py` |
| Web interface | Dashboard, Findings (filters, search, sorting, paging), Finding Details, Ranking, Review queue, Audit history, Reports, Assets, Import | `patchwise/web/` |
| Login and access control | Users with roles (analyst can decide, viewer is read-only), scrypt password hashing, server-side sessions (8 hours), CSRF tokens, lock after 5 failed logins in 15 minutes, user management command | `patchwise/auth/` |
| Demo database builder | One command that loads data, runs matching and prints a summary | `patchwise/demo.py` |
| Automated tests | pytest suite for ingest, matching, ranking, explanation, review, export, authentication and the web pages | `tests/` |

### 2. Partially implemented

| Area | Done | Still missing |
|---|---|---|
| LLM explanations | Prompt builder, provider-independent adapter, validator and automatic template fallback | No real LLM provider is connected. The web app currently shows the **template** explanation. An API key would be read from an environment variable, never from code |
| Ranking weights | Weights are configurable and the sensitivity analysis exists | The 20/25/25/15/15 weights are our own **initial, unvalidated** choice. Literature-based justification is not finished |
| Priority labels (Critical / High / Medium / Low) | Shown on the dashboard, Findings and Reports | They are display bands of the score (90 / 70 / 50), our own initial choice. They never change a score or rank |
| Evaluation | The building blocks (stability and sensitivity functions) exist | A formal evaluation with recorded results (reproducibility, explanation consistency) is not written up yet |
| Manual testing | 56 manual test cases are written | They have not been executed yet, so none is recorded as passed |
| Real-data workflow | Download tool and loaders exist | The downloaded real data files are not stored in Git; they are fetched locally |
| Web assets | Pages work | Bootstrap, icons and fonts load from a CDN, so an internet connection is needed to see icons |

### 3. Planned / not implemented

- Real LLM provider (Gemini or Groq) connected through an environment variable
- PDF export (CSV and Markdown work)
- Interactive what-if screen where the analyst changes weights in the browser
- Per-finding remediation guidance beyond the exported shortlist
- Cloud / VPS deployment for demonstration
- User management screen (users are created with a command today)
- Offline (vendored) copies of Bootstrap, icons and fonts

## Setup

Requires **Python 3.11 or newer** (the code uses `tomllib`; tested with Python 3.13 and 3.14).

```powershell
# Windows PowerShell, from the project folder
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
python -m pytest
```

```bash
# Linux / macOS
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest
```

### Dependencies

The code imports these third-party packages: **FastAPI** (web), **Uvicorn** (server), **Jinja2** (page templates), **python-multipart** (file and form uploads), **httpx** (used by the web tests) and **pytest**. Everything else is the Python standard library (`sqlite3`, `csv`, `json`, `hashlib`, `urllib`, `tomllib`, ...). The exact pinned list is in `requirements.txt` and `requirements-dev.txt`.

## Run the web app

1. **Create a user** (the password is typed at a hidden prompt):
   ```powershell
   python -m patchwise.auth create-user --username insha --role analyst
   ```
   Use `--role viewer` for a read-only user. Other commands: `list-users`, `deactivate-user`, `set-password`.

2. **Start the server**:
   ```powershell
   uvicorn patchwise.web.app:create_app --factory --reload
   ```

3. Open <http://127.0.0.1:8000>, log in, then open **Findings** and press **Run matching**.

### Load data

- **Inventory and SBOMs:** web page **Import data**, or the demo builder below.
- **NVD / KEV / EPSS public data:** download with the fetch tool, then load them with the demo builder:
  ```powershell
  python -m patchwise.ingest.fetch_public            # needs internet; --only kev|nvd|epss for one source
  python -m patchwise.demo --data data/real --db data/demo.db --fresh
  $env:PATCHWISE_DB = "data/demo.db"                 # use the demo database in the web app
  python -m patchwise.auth create-user --username insha --role analyst
  uvicorn patchwise.web.app:create_app --factory --reload
  ```
  `--fresh` only deletes a database whose file name contains "demo".

The environment variable `PATCHWISE_DB` selects another database file. `NVD_API_KEY` is optional for the download tool. API keys must never be committed; use a local `.env` (ignored by Git). Copy `.env.example` as a starting point.

## Project layout

```
config/            scoring_config.toml (factor weights and value mappings)
data/
  synthetic/       synthetic assets and SBOMs (safe to share)
  snapshots/       small sample NVD / KEV / EPSS files used by tests
  real/            team inventory and SBOMs; downloaded public data is git-ignored
deploy/            deployment-related files (not yet used for a live deployment)
docs/              SRS, glossary, scope and decision register
eval/              evaluation-related files (formal results not written up yet)
patchwise/
  auth/            users, passwords (scrypt), sessions, CSRF, login lock, user command
  db/              SQLite connection and schema files
  explain/         template explanation, LLM adapter, validator
  export/          CSV and Markdown reports
  ingest/          inventory, SBOM, NVD, KEV, EPSS loaders and download tool
  matching/        software-to-CVE matching and version comparison
  ranking/         scoring engine and stability analysis
  review/          decisions (Accept / Bump / Defer), queue
  web/             FastAPI app and Jinja2 templates
  services.py      the layer between the web pages and the other modules
  demo.py          demo database builder
tests/             automated tests
```

## Database

SQLite file (default `data/patchwise.db`, git-ignored). Tables: `assets`, `components`, `cves`, `cve_affected_products`, `kev`, `epss`, `matches`, `data_fetch_log`, `decisions`, `users`, `sessions`, `login_attempts`. The schema is in `patchwise/db/schema*.sql`.

## How the score works

`score = 100 x sum(weight_i / total_weight x value_i)` over five factors: CVSS (20), EPSS (25), CISA KEV (25), asset criticality (15), asset exposure (15). A factor with no data gives 0 points and is marked unknown, never guessed. The weights are initial values, not validated ones. The score and rank never depend on any LLM. The analyst's Accept / Bump / Defer decisions do not change a score or rank; they only reorder a separate review queue (bumped first, deferred last) and are kept in the audit history.

## Security notes (only what is implemented)

Passwords are stored as scrypt hashes, never in plain text. Every page except `/login`, `/health` and `/welcome` requires login on the server. Changing actions (decisions, matching, uploads) need the analyst role and a valid CSRF token. Secrets are read from environment variables, not from code. These controls are covered by automated tests, but PatchWise has not had an independent security review.

## License

MIT. See `LICENSE`.