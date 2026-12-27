# Demo Guide & 15-Minute Live Final-Round Cheat Sheet

## Short Demo Walkthrough (~2.5 minutes)

1. **One-command run on any folder (30s):**
   ```bash
   python3 -m src.cli run --data-dir coherent-clinical-data-csv
   ```
   Point out:
   - Exact research question answer: **`66` patients** (mention 4 same-day-only patients excluded!)
   - **0 silent drops**: `1,249` exact duplicates removed, `70` `STOP < START` flagged, `141` meds + `2,081` obs post-death flagged — all logged in `quarantine` with zero PII.
   - **16,909,962** DB text cells scanned → `0` ID leaks, `0` UUID hits, `0` SSN hits.

2. **Show the real-data unit catch & bonus features (45s):**
   - Globulin `10834-0` mislabeled `g/L` (`2.0–3.5`) → relabeled without ×10 scaling.
   - Consistent per-patient **1,461-day Gregorian cycle** date shifting (show `audit` command proving invariance).
   - **Differencing-attack simulator** output right on the research question:
     `HbA1c > 5.7%` (**66**) − `HbA1c > 5.8%` (**65**) = **1 patient** exposed despite `< 10` suppression!

3. **Show "Break Your Own Pipeline" tests (45s):**
   ```bash
   python3 -m unittest discover -s tests -v
   ```
   Highlight all 7 bad-input tests passing in `< 0.1s` (wrong HbA1c unit, `2020-02-30`, orphan patient, `DEATHDATE < BIRTHDATE`, `999%` HbA1c, singling-out & zero-count uniform suppression, SQL injection & `/api/v1/patients` blocked with `403`).

4. **Show Query API blocking raw records & small cells (30s):**
   ```bash
   python3 -m src.cli serve --db-path artifacts/platform.db --port 8000
   ```
   - `GET /api/v1/research-question` → `200`, `patient_count: 66`
   - `GET /api/v1/patients` → `403 Forbidden`
   - `POST /api/v1/query` with narrow cohort (`< 10`) → `403 Forbidden`, `suppressed: true`

---

## 15-Minute Live Call Cheat Sheet

### How to answer a surprise research question in 20 seconds
Run a quick read-only query against `artifacts/platform.db`:
```bash
python3 -c '
import sqlite3
conn = sqlite3.connect("file:artifacts/platform.db?mode=ro", uri=True)
print(conn.execute("""
    SELECT COUNT(DISTINCT p.patient_id)
    FROM patients p
    -- add condition / med / obs joins here
""").fetchone()[0])
'
```
Or call `SafeQueryService("artifacts/platform.db").execute_query(CohortQuery(...))` so `< 10` suppression is automatically enforced!

### Common quick modifications judges might ask for
- **Change k-anonymity threshold (`10 -> 5` or `20`):** `--k-threshold 20` on CLI or `k_threshold` in `src/config.py`.
- **Change HbA1c threshold (`5.7 -> 6.5`):** `HBA1C_DEFAULT_THRESHOLD` in `src/config.py` (or pass `"lab_value": 6.5` to `POST /api/v1/query`).
- **Include same-day HbA1c (`>=` instead of `>`):** change `o.obs_date > fd.first_start_date` to `>=` in `src/query_api.py` (answer changes `66 -> 70`!).
- **Quarantine a new bad lab unit:** add entry to `EXPECTED_CANONICAL_UNIT` in `src/config.py`.
- **Add a new API filter (e.g., `is_deceased`):** add field to `CohortQuery` + 3 lines in `_build_count_sql()` in `src/query_api.py`.
