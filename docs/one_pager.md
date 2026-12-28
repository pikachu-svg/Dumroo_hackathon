# Mini Clinical Data Platform — One-Page Design Write-Up

**Research Question Result:** **`66` patients** (adults `>= 18` at first metformin start, SNOMED `44054006` Diabetes, at least one HbA1c `4548-4` `> 5.7%` on a **strictly later** calendar day; **4** same-day-only patients excluded; independently verified by `src/verify.py` double programming).

---

## 1. Architecture & Design

Built purely with **Python 3.11+ standard library** (`sqlite3`, `csv`, `hmac`, `http.server`, `unittest`) so judges run one command on any dataset folder with **zero `pip install` risk**.

**Flow:** `4 CSVs → Validate/Normalize/Screen/Quarantine → HMAC Pseudonymize + 1,461-day Shift → Build .tmp → PII Leak Gate → Atomic os.replace(platform.db) → Read-Only API + Bitmask Cell-Partition Ledger`.
Raw PII never touches the database file — not even `quarantine` or `artifacts/audit_log.csv`.

### Key Data Quality & Privacy Rules (Real Dataset: 1,891,032 Rows)
| Rule | Rows Affected | Rationale |
|---|---|---|
| `OBS_EXACT_DUPLICATE` | 1,249 removed | Exact duplicates in `observations.csv` (quarantined, not silently dropped) |
| `MED/OBS_TIMESTAMP_TRUNCATED` | 371,210 / 1,479,160 | Truncate ISO timestamps to `YYYY-MM-DD` **as written** (no timezone shift) |
| `MED_GENERIC_NAME_NORMALIZED` | 371,210 | Lowercase generic name (strips strengths, forms, salts, brands, Tall Man casing, `NDA` prefixes, day-packs, Synthea typo `hydrocholoride`) |
| `OBS_UNIT_MISLABELLED_2885-2` | 12,773 repaired | Total Protein values `> 15.0` labeled `g/dL` (med `68.6`) are physically `g/L`; rescaled `×0.1` to `g/dL` |
| `OBS_UNIT_NORM_10834-0` | 12,773 relabeled | Globulin labeled `g/L` has values `2.0–3.5` (med `2.7`, already `g/dL`); relabeled **without** `×10` scaling |
| `OBS_UNIT_NORM_33914-3` / `1742-6,1920-8,6768-6` | 14,640 / 10 each | Standardized `mL/min → mL/min/{1.73_m2}` and `[iU]/L → U/L` (1:1) |
| `OBS_TEXT_TOO_LONG_SUPPRESSED` | 2,144 redacted | Suppressed `>200`-char free-text payloads (all `29303009` ECG waveforms) |
| `OBS_TEXT_SUPPRESSED_RARE` | 89 redacted | Redacts rare free-text observation values shared by `< 10` patients |
| `PAT_SHARED_SSN_FLAGGED` | 14 flagged (7 pairs) | Distinct patients sharing an SSN kept separate & flagged (SSN redacted) |
| `MED_STOP_BEFORE_START_FLAGGED` | 70 flagged | Inverted `STOP < START` acute CV orders; nullified `STOP`, retained `START` |
| `MED/OBS_AFTER_DEATH_FLAGGED` | 141 / 2,081 flagged | `+1d` UTC boundary meds & post-death obs retained with `after_death_flag=1` |
| `COND/MED_ONGOING_BLANK_STOP` | 22,007 / 11,819 | Blank `STOP` preserved as `NULL` with `is_ongoing=1` |
| `PAT_PII_SCRUBBED` / `PAT_DATE_SHIFTED` | 3,539 / 3,539 | Dropped 15 PII columns; HMAC-SHA256 pseudonyms for `Id`/`ENCOUNTER`/`PAYER` |

### Privacy, Bad-Input Resilience & Differencing Defense
- **Identifier & Code Screening (`IdentifierScreener`):** Token-set + squashed-ID scanner catches patient IDs, dashed/dashless SSNs, licences, passports, names, and addresses planted inside free-text notes (`OBS_TEXT_PII_REDACTED`) or codes (`*_IDENTIFIER_IN_CODE`).
- **Query API + Live `CellPartitionLedger`:** Read-only SQLite (`mode=ro`), parameterized SQL, uniform `403` for `< 10` (including `0`) and raw-record endpoints, plus rounded catalogue `/api/v1/counts/{diagnoses|drugs|labs}` (floored to multiples of `10`).
- **Defeating multi-query differencing attacks:** Without a multi-query guard, our simulator exposes **`1` patient** on the real dataset: `HbA1c > 5.7%` (**66**) − `HbA1c > 5.8%` (**65**) = **1**. Our **arbitrary-precision integer bitmask `CellPartitionLedger`** (`query_api.py`, ON by default) tracks the disjoint atoms of all prior queries and refuses any query creating a non-empty sub-cell `< 10` — blocking pairwise subtraction, complements, **and** 4-query inclusion-exclusion (`A - A&X - A&Y + A&X&Y`). Measured utility (`measure_ledger_utility()`, 20 shuffled runs after the research question): accepts **`95%`** (2nd query), **`30%`** (3rd), **`20%`** (4th), **`15%`** (5th). In production, pair with differential privacy (ε-budget), coarse lab bins, auth/rate limiting, and per-user query auditing.
- **Verification:** `17` automated tests (`tests/test_platform.py`, incl. `NaN`/`Infinity`/surrogate rejection, row-conservation check, & `<10` masking in `verify`) + `demo/red_team.py` (12 injected bad inputs including PII in a note & SSN as a code) + `cli.py verify` (independent pure-CSV double programming).

---

## 2. Optional Bonuses Built
1. **Consistent Per-Patient Date Shifting (`privacy.py`):** Non-zero multiples of **`1,461` days** (4 Gregorian years, `±4 / ±8` yrs). *Why?* Arbitrary `±180`-day shifts failed our leap-day test (`2000-02-29` flipped age `17 → 18`!). Multiples of `1,461` guarantee exact invariance of both `t2 − t1` elapsed days and calendar age across 1901–2099. Shift offsets are never saved.
2. **PII Leak Scanner + Differencing Simulator + Live Bitmask Ledger + Double-Programming Verifier:** Inspired by prefix-sum inversion and clinical-trial QA. Scans **`16,907,815`** DB cells + API JSON (`0` leaks), proves real-dataset differencing vulnerability (`66 − 65 = 1`), then blocks it live.

---

## 3. Limits & What We Left Out (and Why)
- **No differential privacy noise:** Deliberately omitted on `/api/v1/research-question` so exact verification (`66`) remains verifiable; documented as the production complement to the `CellPartitionLedger`.
- **No IFCC (`mmol/mol`) → NGSP (`%`) auto-conversion:** Unexpected HbA1c units are safely quarantined rather than risked via silent conversion.
- **Post-90 ages & third-party names:** Patients aged `> 89` retain exact shifted birth years (production Safe Harbor would cap ages `90+` and apply NER to scrub third-party names not in `patients.csv`).
- **Ledger persistence & scale:** `CellPartitionLedger` checks `O(atoms)` in-memory bitmasks and persists hex masks to `artifacts/query_ledger.json`; a rebuild resets the file. Production needs auth, per-user budgets, and Postgres/DuckDB + TLS.
- **No web UI:** Prioritized airtight correctness, privacy proofs, zero-install portability, and fast live-round SQL tweaks.

---

## 4. AI Collaboration Log
| What AI was used for | What AI got wrong / missed | What we changed or rejected |
|---|---|---|
| Spec analysis, architecture & timeline | Tried reading `~/Downloads/` inside sandbox (`Operation not permitted`) | Moved dataset into workspace and added `.gitignore` immediately |
| Picking DB & API stack | Suggested `duckdb` + `fastapi` before checking Python 3.14.3 environment | Switched to Python stdlib (`sqlite3 3.50.4` + `http.server`) for zero-install reliability |
| Normalizing multi-unit labs | Naive rule assumes `1 g/dL = 10 g/L` for Globulin `10834-0` | Checked real distributions (`2.0–3.5` vs `2.4–4.0`); **rejected ×10 scaling** |
| Single-unit anomaly profiling | Initial profiler only checked *multi-unit* codes, missing `2885-2` Total Protein (`68.6 g/dL`!) | Added value-aware `VALUE_MISLABEL_RULES` scaling `>15.0` by `×0.1` (12,773 rows) |
| RxNorm generic drug parser | Split on `"/"`, breaking `4000 UNT/ML` into `'epoetin alfa / ml'` | Fixed regex splitter + stripped `NDA` prefixes & day-pack suffixes |
| Date shifting | Arbitrary `±180`-day shift flipped leap-day age (`12 → 13`!) | Replaced with non-zero multiples of **1,461 days** (4 Gregorian years) |
| Free-text & multi-query privacy | v1 didn't screen free-text notes/codes, suppress rare/ECG text, or code a live ledger | Added `IdentifierScreener`, waveform/rare text suppression, `PAT_SHARED_SSN_FLAGGED`, atomic swap, `audit_log.csv`, bitmask `CellPartitionLedger`, `verify.py`, and `demo/red_team.py` |
| Final edge-case audit (v2.1) | Python `float("NaN")` / `"1e999"` passed `try: float(...)` without error; `verify.py` could print `<10` on tiny folders | Added `math.isfinite()` in CSV/API/`verify.py`, rejected lone UTF-16 surrogates, added row-conservation guard, masked `<10` in `verify.py`, and added `measure_ledger_utility()` |
