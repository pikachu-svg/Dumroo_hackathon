"""Independent Double-Programming Verifier (clinical-trial QA pattern).

Re-computes the exact research question directly from the raw CSV files using
ZERO shared logic with `normalize.py`, `privacy.py`, or `query_api.py` (only
public clinical code constants from `config.py`).

Uses strict calendar-date regex validation, strict numeric/unit checks, exact
completed-years age calculation on the earliest metformin start date, and strict
later-day (`obs_date > first_metformin_date`) comparison.
"""

from __future__ import annotations

import csv
import math
import re
from datetime import date
from pathlib import Path
from typing import Any

from src.config import (
    DIABETES_SNOMED_CODE,
    HBA1C_DEFAULT_THRESHOLD,
    HBA1C_EXPECTED_UNIT,
    HBA1C_LOINC_CODE,
    K_ANONYMITY_THRESHOLD,
    METFORMIN_KEYWORD,
    MIN_ADULT_AGE,
)
from src.query_api import SafeQueryService

_STRICT_DATE_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})(?:$|T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?$)"
)


def _strict_day(raw: str) -> date | None:
    m = _STRICT_DATE_RE.match(raw.strip())
    if not m:
        return None
    try:
        d = date.fromisoformat(m.group(1))
    except ValueError:
        return None
    if d.year < 1850 or d.year > 2100:
        return None
    return d


def _completed_age(birth: date, as_of: date) -> int:
    return (as_of.year - birth.year) - (1 if (as_of.month, as_of.day) < (birth.month, birth.day) else 0)


def _mask_small(count: int, k_threshold: int) -> int | str:
    return count if count >= k_threshold else f"<{k_threshold} (suppressed)"


def verify_against_raw_csvs(
    data_dir: Path,
    db_path: Path,
    *,
    k_threshold: int = K_ANONYMITY_THRESHOLD,
) -> dict[str, Any]:
    """Compare clean DB answer against an independent pure-CSV calculation."""
    births: dict[str, date] = {}
    with (data_dir / "patients.csv").open("r", encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            pid = row["Id"].strip()
            b = _strict_day(row["BIRTHDATE"])
            d_raw = row["DEATHDATE"].strip()
            d = _strict_day(d_raw) if d_raw else None
            if not pid or b is None or (d_raw and d is None) or (d and d < b):
                continue
            if pid not in births:
                births[pid] = b

    diabetic: set[str] = set()
    with (data_dir / "conditions.csv").open("r", encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            pid = row["PATIENT"].strip()
            s = _strict_day(row["START"])
            if pid in births and s is not None and s >= births[pid]:
                if row["CODE"].strip() == DIABETES_SNOMED_CODE:
                    diabetic.add(pid)

    first_met: dict[str, date] = {}
    with (data_dir / "medications.csv").open("r", encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            pid = row["PATIENT"].strip()
            if pid not in births or pid not in diabetic:
                continue
            s = _strict_day(row["START"])
            if s is None or s < births[pid]:
                continue
            if METFORMIN_KEYWORD in row["DESCRIPTION"].lower():
                if pid not in first_met or s < first_met[pid]:
                    first_met[pid] = s

    eligible = {
        pid: start
        for pid, start in first_met.items()
        if _completed_age(births[pid], start) >= MIN_ADULT_AGE
    }

    matched: set[str] = set()
    same_day_only: set[str] = set()
    with (data_dir / "observations.csv").open("r", encoding="utf-8", newline="") as fh:
        reader = csv.reader(fh)
        header = next(reader)
        ix = {c: i for i, c in enumerate(header)}
        i_pat, i_dt, i_code, i_val, i_unit, i_type = (
            ix["PATIENT"], ix["DATE"], ix["CODE"], ix["VALUE"], ix["UNITS"], ix["TYPE"]
        )
        for row in reader:
            if len(row) != len(header):
                continue
            if row[i_code].strip() != HBA1C_LOINC_CODE:
                continue
            if row[i_unit].strip() != HBA1C_EXPECTED_UNIT:
                continue
            if row[i_type].strip() != "numeric":
                continue
            pid = row[i_pat].strip()
            if pid not in eligible:
                continue
            dt = _strict_day(row[i_dt])
            if dt is None or dt < births[pid]:
                continue
            try:
                val = float(row[i_val].strip())
            except ValueError:
                continue
            if not math.isfinite(val) or not (0.0 < val <= 30.0):
                continue
            if val > HBA1C_DEFAULT_THRESHOLD:
                if dt > eligible[pid]:
                    matched.add(pid)
                elif dt == eligible[pid]:
                    same_day_only.add(pid)

    raw_count = len(matched)
    service = SafeQueryService(db_path)
    pipeline_count = service.research_question_raw_count_for_verification()

    return {
        "passed": raw_count == pipeline_count,
        "independent_raw_csv_count": _mask_small(raw_count, k_threshold),
        "clean_db_pipeline_count": _mask_small(pipeline_count, k_threshold),
        "same_day_only_excluded_count": _mask_small(len(same_day_only - matched), k_threshold),
    }
