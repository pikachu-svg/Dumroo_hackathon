# AI Collaboration Log

This log is updated continuously as each module is built, so our final one-page write-up accurately records:
1. What AI was used for
2. What AI got wrong or missed
3. What we changed, rejected, or verified independently

| Date (IST) | Module / Step | What AI was used for | Issue / Mistake caught | Change / Decision made |
|---|---|---|---|---|
| 2026-12-27 20:15 | Planning | Reading problem statement PDF and designing modular architecture + timeline | Initial attempt tried reading `/Users/mg/Downloads/...` directly inside sandbox (`Operation not permitted`) | Moved `coherent-clinical-data-csv/` into workspace and immediately added `.gitignore` to ensure raw data is never uploaded |
| 2026-12-27 21:21 | Setup | Creating repo scaffold, `.gitignore`, `requirements.txt`, AI log | Noted Python 3.14.3 is installed (newest release — some prebuilt wheels like `duckdb` may need compatibility check) | Chose Python stdlib (`sqlite3 3.50.4` + `http.server`) for core pipeline and API so judges need zero external installs and avoid wheel failures on any Python 3.11+ |
| 2026-12-27 21:25 | Module 1 (`profiler.py`) | Profiling all 4 real CSV files (~1.89M rows) | **Critical catch**: Naive unit conversion rule says `1 g/dL = 10 g/L` for Globulin (`10834-0`). Actual data showed `g/L` rows range `2.0–3.5` (med `2.7`) and `g/dL` rows range `2.4–4.0` (med `3.4`) — physiologically BOTH are already `g/dL` (Synthea mislabeled `g/L`)! | Rejected ×10 conversion; standardize unit label to `g/dL` with documented source-data anomaly note. Also found 1,249 exact duplicate rows in `observations.csv`, 70 `STOP < START` rows in `medications.csv`, 141 meds at `+1 day` after death (UTC boundary), and 2,081 observations after death |
| 2026-12-27 21:26 | Module 3–4 (`normalize.py`, `privacy.py`) | Automated boundary tests on leap-day birthday + RxNorm drug parsing | **Two real bugs caught by tests**: (1) Splitting drug names on `"/"` instead of `" / "` broke `4000 UNT/ML` into `'epoetin alfa / ml'`. (2) Arbitrary `±180`-day date shift flipped a `2000-02-29` leap-day patient's age on `2018-02-28` from `17` to `18` (`12 -> 13`!) across a leap-year boundary | Fixed drug splitter to `re.split(r"\s+/\s+", ...)` and changed default date shifting to non-zero multiples of **1,461 days** (4 Gregorian years, `±4 / ±8 years`), guaranteeing exact invariance of both `t2 - t1` elapsed days and exact calendar age (including Feb 29) across 1901–2099 |
