# Mini Clinical Data Platform — One-Page Design Write-Up

**Research Question Result:** **66 patients** (adults `>= 18` at first metformin start, SNOMED `44054006` Diabetes, at least one HbA1c `4548-4` `> 5.7%` on a **strictly later** calendar day; **4** same-day-only patients correctly excluded; independently cross-checked with a brute-force CSV script).

---

## 1. Architecture & Design

We chose **Python 3.11+ standard library only** (`sqlite3`, `csv`, `hmac`, `http.server`, `unittest`) so judges can run the entire pipeline on any dataset folder with **one command and zero `pip install` risk**.

**Streaming zero-PII pipeline:** `CSV -> Validate/Normalize/Quarantine -> HMAC Pseudonymize + Date Shift -> Clean SQLite (platform.db) -> Read-Only Aggregate HTTP API -> Automated Audit`.
Raw PII never touches the database file — not even in the `quarantine` table (rejected rows store file, row number, rule ID, action, and sanitized reason only).

### Key Data Quality & Normalization Rules (Real Dataset: 1,891,032 Rows)
| Rule | Rows Affected | Rationale |
|---|---|---|
| `OBS_EXACT_DUPLICATE` | 1,249 removed | Exact row duplicates in `observations.csv` (quarantined, not silently dropped) |
| `MED_TIMESTAMP_TRUNCATED` / `OBS_TIMESTAMP_TRUNCATED` | 371,210 / 1,479,160 | Truncate ISO timestamps to `YYYY-MM-DD` **as written** (no timezone shift) |
| `MED_GENERIC_NAME_NORMALIZED` | 371,210 | Lowercase generic name (strips strengths, forms, salts, brand tags, Tall Man casing, `NDA` prefixes, and Synthea typo `hydrocholoride`) |
| `OBS_UNIT_NORM_10834-0` (Globulin) | 12,773 | **Crucial catch:** values labeled `g/L` are `2.0–3.5` (med `2.7`) — same physiological range as `g/dL` (`2.4–4.0`). Relabeled to `g/dL` **without** ×10 scaling |
| `OBS_UNIT_NORM_33914-3` (eGFR) | 14,640 | Standardized `mL/min` → `mL/min/{1.73_m2}` (same numeric scale `1–161`) |
| `OBS_UNIT_NORM_1742-6/1920-8/6768-6` | 10 each | Equivalent `[iU]/L` → `U/L` (1:1) |
| `MED_STOP_BEFORE_START_FLAGGED` | 70 flagged | Inverted `STOP < START` acute CV orders; nullified `STOP`, retained valid `START`, logged in quarantine |
| `MED_AFTER_DEATH_FLAGGED` / `OBS_AFTER_DEATH_FLAGGED` | 141 / 2,081 flagged | Meds all at `+1 day` UTC boundary; obs post-death labs. Retained with `after_death_flag=1` & logged in quarantine |
| `COND_ONGOING_BLANK_STOP` / `MED_ONGOING_BLANK_STOP` | 22,007 / 11,819 | Blank `STOP` preserved as `NULL` with `is_ongoing=1` |
| `OBS_BLANK_UNIT_TEXT` | 51,831 | Blank `UNITS` on text/unitless observations preserved as `NULL` |
| `PAT_PII_SCRUBBED` / `PAT_DATE_SHIFTED` | 3,539 / 3,539 | Dropped 15 PII columns; replaced `Id`/`ENCOUNTER`/`PAYER` with keyed HMAC-SHA256 pseudonyms |

### Privacy, Safety & Bad-Input Resilience
- **Pseudonymization & PII Removal:** `SSN`, `DRIVERS`, `PASSPORT`, `PREFIX`, `FIRST`, `LAST`, `SUFFIX`, `MAIDEN`, `BIRTHPLACE`, `ADDRESS`, `CITY`, `COUNTY`, `ZIP`, `LAT`, `LON` are dropped before DB write. HMAC key comes from `CLINICAL_PLATFORM_HMAC_KEY` env var or ephemeral CSPRNG — never saved to disk or DB.
- **Query API:** Read-only SQLite URI (`mode=ro`), parameterized SQL only, forbids raw SQL/row-export parameters (`400`/`403`), and **uniformly suppresses every count `< 10` (including `0`)** to block zero-vs-nonzero inference.
- **7 Bad-Input Tests (`tests/test_platform.py`):** wrong HbA1c units (`mmol/mol`, `mg/dL`), impossible dates (`2020-02-30`), orphan patient IDs, `DEATHDATE < BIRTHDATE` / `STOP < START`, non-numeric & impossible HbA1c (`999%`), singling-out & zero-count queries, and SQL-injection/raw-export attempts.

### Defending Against Multi-Query Differencing Attacks
Simple `< 10` suppression blocks *single* small-cell queries, **not subtraction across two legal queries**. Our simulator actually proved this on the real dataset:
- `adult diabetic metformin patients with HbA1c > 5.7%` → **66** (allowed, `>= 10`)
- `adult diabetic metformin patients with HbA1c > 5.8%` → **65** (allowed, `>= 10`)
- Difference: **1 patient** inferred in `(5.7%, 5.8%]`!

**How to defend in production:** (1) add calibrated **differential privacy** noise (Laplace/Gaussian) with a per-user privacy budget (ε-tracking) and refuse further queries once exhausted; (2) restrict numeric filters to **coarse pre-defined clinical bins** (e.g., `< 5.7`, `5.7–6.4`, `>= 6.5`); (3) apply **consistent deterministic rounding/bucketing** (e.g., round counts to nearest 5) with query-set hashing so repeating queries cannot average out noise; (4) audit correlated query sequences per analyst session.

---

## 2. Optional Bonuses Built
1. **Consistent Per-Patient Date Shifting (`privacy.py`):** Shifts every date across all 4 files by the same non-zero multiple of **1,461 days** (4 Gregorian years, `±4` or `±8` years). *Why 1,461?* Our leap-day test proved arbitrary `±180`-day shifts can cross a leap-year boundary and flip a `2000-02-29` patient's age on `2018-02-28` from **17 to 18**! Multiples of 1,461 days guarantee *exact* invariance of both elapsed day intervals and calendar age across 1901–2099. Shift offsets are never stored in the DB.
2. **Automated Privacy Leak Scanner + Differencing-Attack Simulator (`audit.py`):** Inspired by prefix-sum inversion in competitive programming. Scans **16,909,962** text cells in `platform.db` + API JSON responses (`0` original ID leaks, `0` UUID hits, `0` SSN hits) and actively attacks our own public API to find real `(Q1 >= 10, Q2 >= 10)` pairs exposing `< 10` or `1` patient.

---

## 3. Limits & What We Left Out (and Why)
- **No coded differential privacy / query-budget engine:** Left out per prompt ("you don't need to code that part") to avoid distorting the exact research-question answer (`66`) judges verify; documented design above.
- **No IFCC (`mmol/mol`) → NGSP (`%`) auto-conversion:** Intentionally quarantined unexpected units for HbA1c (`4548-4`) rather than risking silent unit corruption; easy 1-line addition to `UNIT_NORMALIZATION_RULES` if clinically required.
- **No web UI:** Prioritized airtight correctness, privacy auditing, zero-setup portability, and fast live-round SQL adaptability over frontend polish.
- **Date-shift cycle space:** Default `±4 / ±8 years` (4 choices) prioritizes exact leap-year/age mathematical invariance over maximum calendar entropy; in production, combine with year-level generalization (`birth_year` buckets) and DP.
- **SQLite vs. warehouse:** Single-node SQLite (`~1 min` build on 1.89M rows) fits a 340 MB dataset with zero infra; production scale would swap to DuckDB/Postgres + RBAC/TLS/audit logging.

---

## 4. AI Collaboration Log
| What AI was used for | What AI got wrong / missed | What we changed or rejected |
|---|---|---|
| Reading PDF spec, designing architecture & timeline | First attempted reading `~/Downloads/` inside sandbox (`Operation not permitted`) | Moved dataset into workspace and added `.gitignore` immediately before running any code |
| Picking database/API stack | Suggested `duckdb` + `fastapi` before checking the local Python 3.14.3 environment (neither installed) | Switched core pipeline & HTTP API to Python stdlib (`sqlite3 3.50.4` + `http.server`) for zero-install reliability |
| Normalizing multi-unit labs (`10834-0` Globulin) | Naive textbook rule assumes `1 g/dL = 10 g/L` | Checked real value distributions first (`g/L`: 2.0–3.5 vs `g/dL`: 2.4–4.0); **rejected ×10 scaling** and documented Synthea mislabel |
| Writing RxNorm generic drug parser | Initial regex split on `"/"` instead of `" / "`, turning `4000 UNT/ML` into `'epoetin alfa / ml'` | Changed to whitespace-delimited splitter and audited all 164 real drug names (also stripped `NDA` codes & `28 Day` packs) |
| Designing per-patient date shifting | Initial arbitrary `±180`-day shift failed our leap-day boundary test (`12 -> 13`!) | Replaced with non-zero multiples of **1,461 days** (4 Gregorian years) to guarantee exact age & interval invariance |
| Writing unit test for HTTP API | Initial test bound a live TCP socket, blocked inside sandbox | Rewrote test to invoke `ClinicalAPIHandler` directly in-process with `io.BytesIO` so all tests pass anywhere |
