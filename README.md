# Mini Clinical Data Platform

**Dumroo Hackathon 2026 — Problem 3 · Healthcare**

A zero-dependency Python pipeline that transforms raw clinical CSV files (`patients.csv`, `conditions.csv`, `medications.csv`, `observations.csv`) into one clean, pseudonymized, date-shifted SQLite store with a read-only, privacy-guarded cohort-count Query API, an automated PII leak scanner, and a live differencing-attack simulator.

> **Important:** Raw clinical data is **excluded** via `.gitignore` and must never be committed or uploaded. No patient IDs, answers, passwords, or API keys are hardcoded anywhere in this repository.

---

## Quick Start (Zero External Installs Required)

Requires only **Python 3.11+** (uses only the Python standard library: `sqlite3`, `csv`, `hmac`, `http.server`, `unittest`).

### 1. Run the entire pipeline on ANY folder (one command)

```bash
python3 -m src.cli run --data-dir /path/to/coherent-clinical-data-csv
```

What this does in one command:
1. Validates the 4 CSV files and schemas.
2. Streams every row through normalization, referential-integrity checks, deduplication, and quarantine logging (never silently dropping a row, never storing raw PII).
3. Scrubs 15 PII columns, replaces all original IDs (`Id`/`PATIENT`, `ENCOUNTER`, `PAYER`) with stable keyed HMAC-SHA256 pseudonyms, and applies consistent per-patient calendar date shifting (`±1,461 · k` days).
4. Answers the diabetes/metformin/HbA1c research question through the privacy-guarded query engine.
5. Runs the **Automated PII Leak Scanner** (scanning all DB cells + API outputs) and the **Differencing-Attack Simulator**.
6. Writes the clean database to `artifacts/platform.db` and the summary report to `artifacts/run_report.json`.

Optional flags:
- `--no-date-shift` — disable per-patient date shifting
- `--db-path <path>` — choose output SQLite path
- `--report-out <path>` — choose JSON report path
- `--k-threshold 10` — small-cell suppression threshold (default `10`)

Optional stable HMAC key across separate runs (never hardcoded or saved to disk):
```bash
export CLINICAL_PLATFORM_HMAC_KEY="your-random-secret-here"
```

### 2. Verify date-shift invariance & run full privacy audit

```bash
python3 -m src.cli audit --data-dir /path/to/coherent-clinical-data-csv --db-path artifacts/platform.db
```

### 3. Start the privacy-guarded Query API

```bash
python3 -m src.cli serve --db-path artifacts/platform.db --port 8000
```

Endpoints:
- `GET  /api/v1/health` — service status & endpoint list
- `GET  /api/v1/research-question` — exact answer to the hackathon research question
- `POST /api/v1/query` — parameterized cohort count query (returns `403` for counts `< 10`, including `0`, and `400` for SQL/raw-row/unit-mismatch attempts)
- `GET  /api/v1/audit/rules` — exact row count affected by every rule
- `GET  /api/v1/audit/quarantine-summary` — grouped quarantine counts (zero PII)
- `GET  /api/v1/audit/metadata` — run metadata (never stores secret key or shift offsets)
- `GET  /api/v1/patients` (and `/records`, `/rows`, `/raw`, `/export`) — always returns `403 Forbidden`

Example `POST /api/v1/query`:
```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/query \
  -H "Content-Type: application/json" \
  -d '{"condition_code":"44054006","drug_generic":"metformin","min_age_at_first_drug":18,"lab_code":"4548-4","lab_op":">","lab_value":5.7,"lab_unit":"%","lab_after_first_drug":true}'
```

### 4. Run the automated test suite (including 7 bad-input tests)

```bash
python3 -m unittest discover -s tests -v
```

---

## Project Layout

```text
src/
├── config.py     # Schema contracts, PII policy, validated unit rules (no IDs/secrets)
├── profiler.py   # Module 1: read-only raw CSV anomaly profiler
├── ingest.py     # Module 2: SQLite schema, CSV validator, zero-PII quarantine ledger
├── normalize.py  # Module 3: date, generic drug, unit, dedup, FK integrity + streaming ETL
├── privacy.py    # Module 4: HMAC-SHA256 pseudonymization + Gregorian-cycle date shifting
├── query_api.py  # Module 5: read-only cohort-count HTTP API + uniform <10 suppression
├── audit.py      # Module 6 (Bonus): PII leak scanner, invariance check, differencing sim
└── cli.py        # Module 7: one-command CLI runner (`run`, `audit`, `serve`)
tests/
└── test_platform.py  # Unit, exact boundary (leap-day/same-day), privacy & 7 bad-input tests
docs/
├── one_pager.md      # One-page design, limits, differencing defense, and AI log
├── ai_log.md         # Running chronological log of AI usage & mistakes caught
└── demo_script.md    # Short demo guide + 15-minute live final-round cheat sheet
```

## Research Question Answer (on `coherent-clinical-data-csv`)

> *How many patients aged 18 or over when they started metformin, with type 2 diabetes (SNOMED `44054006`), had at least one HbA1c (LOINC `4548-4`) above 5.7% on a later calendar day than their first metformin start date?*

**Answer: `66` patients** (verified independently by a standalone brute-force CSV script; **4** additional patients had HbA1c `> 5.7%` only on the *same* calendar day and were correctly excluded).
