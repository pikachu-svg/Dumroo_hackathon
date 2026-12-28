# Demo Guide & 15-Minute Live Final-Round Cheat Sheet

## Short Demo Walkthrough (~2.5 minutes)

1. **One-command run on any folder (30s):**
   ```bash
   python3 -m src.cli run --data-dir coherent-clinical-data-csv
   ```
   Highlight:
   - Exact research answer: **`66` patients** (`4` same-day-only excluded)
   - Zero silent drops: `1,249` dupes, `12,773` Total Protein `2885-2` mislabels repaired (`68.6 → 6.86 g/dL`), `12,773` Globulin `10834-0` relabeled *without* `×10` scaling, `2,144` ECG waveforms suppressed, `14` shared-SSN rows flagged
   - `16,907,815` DB text cells scanned → `0` ID leaks, `0` UUID hits, `0` SSN hits
   - Human-readable `artifacts/audit_log.csv` + atomic DB publish

2. **Double-programming verifier & automated tests (30s):**
   ```bash
   python3 -m src.cli verify --data-dir coherent-clinical-data-csv --db-path artifacts/platform.db
   python3 -m unittest discover -s tests -v
   ```
   - `verify` re-computes `66` straight from raw CSVs with zero shared pipeline code.
   - `17/17` tests pass in `0.06s` (including leap-day `1,461`-day invariance, `NaN`/`Infinity`/surrogate checks, and 4-query inclusion-exclusion blocked by the bitmask ledger).

3. **Live "Break Your Own Pipeline" demo (60s):**
   ```bash
   python3 -m demo.red_team --data-dir coherent-clinical-data-csv
   ```
   Shows 12 injected bad rows (including **name + SSN in a note**, **SSN as a LOINC code**, `mmol/mol`, `48%`, `2020-02-30`, orphan patient, malformed CSV line) ALL caught with **0 PII leaks**, followed by:
   - **Without ledger:** `HbA1c > 5.7%` (**66**) − `HbA1c > 5.8%` (**65**) = **1 patient leaked!**
   - **WITH bitmask `CellPartitionLedger`:** second query **BLOCKED (`403`)!**
   - Raw SQL & SQL injection strings **REJECTED / SUPPRESSED**!

4. **Show Query API live (30s):**
   ```bash
   python3 -m src.cli serve --db-path artifacts/platform.db --port 8000
   ```
   - `GET /api/v1/research-question` → `200`, `66`
   - `GET /api/v1/counts/diagnoses` → rounded down to multiples of `10`
   - `GET /api/v1/patients` → `403 Forbidden`

---

## 15-Minute Live Call Cheat Sheet

### Answer a surprise research question in 20 seconds
```bash
python3 -c '
import sqlite3
conn = sqlite3.connect("file:artifacts/platform.db?mode=ro", uri=True)
print(conn.execute("SELECT COUNT(DISTINCT patient_id) FROM patients").fetchone()[0])
'
```
Or call `SafeQueryService("artifacts/platform.db").execute_query(CohortQuery(...))`.

### Fast live code tweaks judges might ask for
- **Change `k` threshold (`10 -> 20`):** `--k-threshold 20` on CLI or `K_ANONYMITY_THRESHOLD` in `src/config.py`.
- **Change HbA1c cutoff (`5.7 -> 6.5`):** `HBA1C_DEFAULT_THRESHOLD` in `src/config.py` (or pass `"lab_value": 6.5` via `POST /api/v1/query`).
- **Include same-day HbA1c (`>=` instead of `>`):** edit `o.obs_date > fd.first_start_date` in `src/query_api.py` (`66 → 70`).
- **Add a new lab unit conversion:** add to `UNIT_NORMALIZATION_RULES` or `VALUE_MISLABEL_RULES` in `src/config.py`.
- **Explain the bitmask ledger in 15s:** "Each patient is 1 bit in a Python int. Released queries partition the universe into disjoint atoms; any new query that splits an atom into a non-empty cell `< 10` is refused — stopping pairwise subtraction, complements, and arbitrary inclusion-exclusion in ~45 lines."
