# Mini Clinical Data Platform

**Dumroo Hackathon 2026 — Problem 3 · Healthcare**

A zero-dependency Python pipeline that transforms raw clinical CSV files (`patients.csv`, `conditions.csv`, `medications.csv`, `observations.csv`) into one clean, pseudonymized, date-shifted SQLite store with a read-only, privacy-guarded cohort-count HTTP API protected by an exact bitmask **Cell-Partition Ledger**, an automated PII leak scanner, an independent double-programming verifier, and an adversarial bad-input demo runner.

> **Important:** Raw clinical data is **excluded** via `.gitignore` and must never be committed or uploaded. No patient IDs, answers, passwords, or API keys are hardcoded anywhere in this repository.

---

## Quick Start (Zero External Installs Required)

Requires only **Python 3.11+** (uses only the Python standard library: `sqlite3`, `csv`, `hmac`, `http.server`, `unittest`).

### 1. Run the entire pipeline on ANY folder (one command)

```bash
./run.sh /path/to/coherent-clinical-data-csv
```

Or invoke the Python CLI directly:

```bash
python3 -m src.cli run --data-dir /path/to/coherent-clinical-data-csv
```

What this does in one command:
1. Validates all 4 CSV files and schemas.
2. Streams every row through normalization, value-aware unit mislabel repair (`2885-2` Total Protein, `10834-0` Globulin), identifier screening (`IdentifierScreener` on codes & free text), referential-integrity checks, deduplication, and zero-PII quarantine logging.
3. Scrubs 15 PII columns, suppresses rare (`< 10` patients) and overly long (`> 200` chars, e.g., ECG waveforms) free-text values, replaces all original IDs (`Id`/`PATIENT`, `ENCOUNTER`, `PAYER`) with stable keyed HMAC-SHA256 pseudonyms, and applies consistent per-patient calendar date shifting (`±1,461 · k` days).
4. Atomically publishes `artifacts/platform.db` only after passing the **Automated PII Leak Scanner** (also exports human-readable `artifacts/audit_log.csv` and `artifacts/run_report.json`).
5. Answers the diabetes/metformin/HbA1c research question and runs the **Differencing-Attack Simulator**.

Optional flags: `--no-date-shift`, `--db-path <path>`, `--report-out <path>`, `--k-threshold 10`.
Optional stable HMAC key across runs (never hardcoded or saved to disk):
```bash
export CLINICAL_PLATFORM_HMAC_KEY="your-random-secret-here"
```

### 2. Independent Double-Programming Verification & Privacy Audit

```bash
python3 -m src.cli verify --data-dir coherent-clinical-data-csv --db-path artifacts/platform.db
python3 -m src.cli audit  --data-dir coherent-clinical-data-csv --db-path artifacts/platform.db
```

### 3. Run the Adversarial "Break Your Own Pipeline" Demo

Injects 12 nasty bad inputs (wrong HbA1c unit `mmol/mol`/`mg/dL`, `48%`, `2020-02-30`, orphan patient, malformed CSV line, **patient name + SSN planted in a lab note**, **SSN planted as a LOINC code**) into a temp copy of the real CSVs, verifies zero leaks & unchanged count (`66`), and attacks the API with pairwise differencing & SQL injection:

```bash
python3 -m demo.red_team --data-dir coherent-clinical-data-csv
```

### 4. Start the Privacy-Guarded Query API (`CellPartitionLedger` ON by default)

```bash
python3 -m src.cli serve --db-path artifacts/platform.db --port 8000
```

Endpoints:
- `GET  /api/v1/health` — status, `k` threshold, and ledger state
- `GET  /api/v1/research-question` — exact answer (`66` patients)
- `POST /api/v1/query` — parameterized cohort count (`403` for counts `< 10`, including `0`, OR any query whose Boolean cell-partition splits an existing cell below `10`!)
- `GET  /api/v1/counts/{diagnoses|drugs|labs}` — catalogue counts floored to multiples of `10` (hiding `< 10`)
- `GET  /api/v1/audit/rules` — exact row count affected by every rule
- `GET  /api/v1/audit/quarantine-summary` — grouped quarantine counts (zero PII)
- `GET  /api/v1/audit/metadata` — non-sensitive run metadata
- `GET  /api/v1/patients` (and `/records`, `/rows`, `/raw`, `/export`) — always returns `403 Forbidden`

### 5. Run the Automated Test Suite (17 Tests)

```bash
python3 -m unittest discover -s tests -v
```

---

## Project Layout

```text
src/
├── config.py     # Schema contracts, PII policy, validated unit & mislabel rules
├── profiler.py   # Module 1: read-only raw CSV anomaly profiler
├── ingest.py     # Module 2: SQLite schema, CSV validator, zero-PII quarantine ledger
├── normalize.py  # Module 3: dates, generic drugs, units, text screening, atomic swap
├── privacy.py    # Module 4: HMAC pseudonyms, 1,461-day shifting, IdentifierScreener
├── query_api.py  # Module 5: read-only HTTP API + bitmask CellPartitionLedger
├── audit.py      # Module 6 (Bonus): PII leak scanner, invariance proof, attack sim
├── verify.py     # Module 7 (Bonus): independent pure-CSV double-programming verifier
└── cli.py        # One-command CLI (`run`, `verify`, `audit`, `serve`)
demo/
├── demo.mp4      # 71s 1080p H.264 walkthrough video (research answer, rules, leaks, red-team)
└── red_team.py   # Adversarial live red-team demo (12 bad inputs + hostile queries)
tests/
└── test_platform.py  # 17 unit, boundary, ledger, hardening & bad-input tests
docs/
├── one_pager.pdf     # Print-ready 1-page design, limits, differencing defense, and AI log
├── one_pager.md      # Markdown source of the one-page write-up
├── ai_log.md         # Chronological log of AI usage & mistakes caught
└── demo_script.md    # Short demo guide + 15-minute live final-round cheat sheet
run.sh                # One-command runner (pipeline + leak scan + verify + 17 tests)
```

## Research Question Answer (`coherent-clinical-data-csv`)

**Answer: `66` patients** (verified identically by the clean date-shifted pipeline and `src/verify.py`; **4** additional patients had HbA1c `> 5.7%` only on the *same* calendar day and were correctly excluded).
