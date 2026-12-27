"""Module 1: Raw CSV dataset profiler.

Inspects all four clinical CSV files (patients, conditions, medications,
observations) without modifying them, reporting schemas, date/timestamp formats,
blank values, exact duplicates, referential integrity, drug/unit variants, and
exact patterns relevant to the diabetes/metformin/HbA1c research question.

Uses only the Python standard library so it runs anywhere with zero setup.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path
from typing import Any


EXPECTED_FILES = (
    "patients.csv",
    "conditions.csv",
    "medications.csv",
    "observations.csv",
)

DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ISO_TS_Z_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
ISO_TS_OFFSET_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}$")
ISO_TS_NAIVE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$")


def classify_date_format(value: str) -> str:
    if not value:
        return "BLANK"
    if DATE_ONLY_RE.match(value):
        return "YYYY-MM-DD"
    if ISO_TS_Z_RE.match(value):
        return "YYYY-MM-DDTHH:MM:SSZ"
    if ISO_TS_OFFSET_RE.match(value):
        return "YYYY-MM-DDTHH:MM:SS±HH:MM"
    if ISO_TS_NAIVE_RE.match(value):
        return "YYYY-MM-DDTHH:MM:SS"
    return f"OTHER:{value[:25]}"


def is_valid_calendar_date(value: str) -> bool:
    if not value:
        return True
    part = value[:10]
    try:
        date.fromisoformat(part)
        return True
    except ValueError:
        return False


def profile_dataset(data_dir: Path) -> dict[str, Any]:
    missing = [name for name in EXPECTED_FILES if not (data_dir / name).is_file()]
    if missing:
        raise FileNotFoundError(f"Missing expected files in {data_dir}: {missing}")

    report: dict[str, Any] = {"data_dir": str(data_dir), "files": {}}

    # ---- 1. patients.csv ----
    patient_ids: set[str] = set()
    duplicate_patient_ids = 0
    patients_stats = _profile_patients(data_dir / "patients.csv", patient_ids)
    duplicate_patient_ids = patients_stats["duplicate_id_count"]
    report["files"]["patients.csv"] = patients_stats

    # ---- 2. conditions.csv ----
    report["files"]["conditions.csv"] = _profile_conditions(
        data_dir / "conditions.csv", patient_ids
    )

    # ---- 3. medications.csv ----
    report["files"]["medications.csv"] = _profile_medications(
        data_dir / "medications.csv", patient_ids
    )

    # ---- 4. observations.csv ----
    report["files"]["observations.csv"] = _profile_observations(
        data_dir / "observations.csv", patient_ids
    )

    report["summary"] = {
        "total_unique_patients": len(patient_ids),
        "duplicate_patient_ids": duplicate_patient_ids,
        "total_rows": sum(report["files"][f]["rows"] for f in EXPECTED_FILES),
    }
    return report


def _profile_patients(path: Path, patient_ids: set[str]) -> dict[str, Any]:
    blanks: Counter[str] = Counter()
    date_formats: dict[str, Counter[str]] = defaultdict(Counter)
    invalid_dates: Counter[str] = Counter()
    seen_rows: set[tuple[str, ...]] = set()
    exact_dupes = 0
    dup_ids = 0
    death_before_birth = 0
    rows = 0
    columns: list[str] = []
    min_birth: str | None = None
    max_birth: str | None = None

    with path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.reader(fh)
        columns = next(reader)
        idx = {col: i for i, col in enumerate(columns)}
        for row in reader:
            rows += 1
            tup = tuple(row)
            if tup in seen_rows:
                exact_dupes += 1
            else:
                seen_rows.add(tup)

            for i, col in enumerate(columns):
                if i >= len(row) or row[i] == "":
                    blanks[col] += 1

            pid = row[idx["Id"]]
            if pid in patient_ids:
                dup_ids += 1
            else:
                patient_ids.add(pid)

            for dcol in ("BIRTHDATE", "DEATHDATE"):
                val = row[idx[dcol]]
                date_formats[dcol][classify_date_format(val)] += 1
                if val and not is_valid_calendar_date(val):
                    invalid_dates[dcol] += 1

            b = row[idx["BIRTHDATE"]][:10]
            d = row[idx["DEATHDATE"]][:10]
            if b:
                if min_birth is None or b < min_birth:
                    min_birth = b
                if max_birth is None or b > max_birth:
                    max_birth = b
            if b and d and is_valid_calendar_date(b) and is_valid_calendar_date(d) and d < b:
                death_before_birth += 1

    return {
        "rows": rows,
        "columns": columns,
        "exact_duplicate_rows": exact_dupes,
        "duplicate_id_count": dup_ids,
        "blank_counts": dict(blanks),
        "date_formats": {k: dict(v) for k, v in date_formats.items()},
        "invalid_dates": dict(invalid_dates),
        "death_before_birth": death_before_birth,
        "birth_range": [min_birth, max_birth],
    }


def _profile_conditions(path: Path, patient_ids: set[str]) -> dict[str, Any]:
    blanks: Counter[str] = Counter()
    date_formats: dict[str, Counter[str]] = defaultdict(Counter)
    invalid_dates: Counter[str] = Counter()
    seen_rows: set[tuple[str, ...]] = set()
    exact_dupes = 0
    orphan_rows = 0
    orphan_patients: set[str] = set()
    stop_before_start = 0
    diabetes_variants: Counter[tuple[str, str]] = Counter()
    diabetes_44054006_patients: set[str] = set()
    rows = 0
    columns: list[str] = []

    with path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.reader(fh)
        columns = next(reader)
        idx = {col: i for i, col in enumerate(columns)}
        for row in reader:
            rows += 1
            tup = tuple(row)
            if tup in seen_rows:
                exact_dupes += 1
            else:
                seen_rows.add(tup)

            for i, col in enumerate(columns):
                if i >= len(row) or row[i] == "":
                    blanks[col] += 1

            pid = row[idx["PATIENT"]]
            if pid not in patient_ids:
                orphan_rows += 1
                orphan_patients.add(pid)

            for dcol in ("START", "STOP"):
                val = row[idx[dcol]]
                date_formats[dcol][classify_date_format(val)] += 1
                if val and not is_valid_calendar_date(val):
                    invalid_dates[dcol] += 1

            s = row[idx["START"]][:10]
            e = row[idx["STOP"]][:10]
            if s and e and is_valid_calendar_date(s) and is_valid_calendar_date(e) and e < s:
                stop_before_start += 1

            code = row[idx["CODE"]]
            desc = row[idx["DESCRIPTION"]]
            if code == "44054006" or "diabet" in desc.lower():
                diabetes_variants[(code, desc)] += 1
            if code == "44054006":
                diabetes_44054006_patients.add(pid)

    return {
        "rows": rows,
        "columns": columns,
        "exact_duplicate_rows": exact_dupes,
        "orphan_rows": orphan_rows,
        "orphan_unique_patients": len(orphan_patients),
        "blank_counts": dict(blanks),
        "date_formats": {k: dict(v) for k, v in date_formats.items()},
        "invalid_dates": dict(invalid_dates),
        "stop_before_start": stop_before_start,
        "diabetes_variants": [
            {"code": c, "description": d, "rows": n}
            for (c, d), n in diabetes_variants.most_common()
        ],
        "snomed_44054006_unique_patients": len(diabetes_44054006_patients),
    }


def _profile_medications(path: Path, patient_ids: set[str]) -> dict[str, Any]:
    blanks: Counter[str] = Counter()
    date_formats: dict[str, Counter[str]] = defaultdict(Counter)
    invalid_dates: Counter[str] = Counter()
    seen_rows: set[tuple[str, ...]] = set()
    exact_dupes = 0
    orphan_rows = 0
    orphan_patients: set[str] = set()
    stop_before_start = 0
    metformin_variants: Counter[tuple[str, str]] = Counter()
    metformin_patients: set[str] = set()
    metformin_tz_samples: list[str] = []
    top_drugs: Counter[str] = Counter()
    rows = 0
    columns: list[str] = []

    with path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.reader(fh)
        columns = next(reader)
        idx = {col: i for i, col in enumerate(columns)}
        for row in reader:
            rows += 1
            tup = tuple(row)
            if tup in seen_rows:
                exact_dupes += 1
            else:
                seen_rows.add(tup)

            for i, col in enumerate(columns):
                if i >= len(row) or row[i] == "":
                    blanks[col] += 1

            pid = row[idx["PATIENT"]]
            if pid not in patient_ids:
                orphan_rows += 1
                orphan_patients.add(pid)

            for dcol in ("START", "STOP"):
                val = row[idx[dcol]]
                date_formats[dcol][classify_date_format(val)] += 1
                if val and not is_valid_calendar_date(val):
                    invalid_dates[dcol] += 1

            s = row[idx["START"]][:10]
            e = row[idx["STOP"]][:10]
            if s and e and is_valid_calendar_date(s) and is_valid_calendar_date(e) and e < s:
                stop_before_start += 1

            code = row[idx["CODE"]]
            desc = row[idx["DESCRIPTION"]]
            top_drugs[desc] += 1
            if "metformin" in desc.lower():
                metformin_variants[(code, desc)] += 1
                metformin_patients.add(pid)
                if len(metformin_tz_samples) < 5:
                    metformin_tz_samples.append(row[idx["START"]])

    return {
        "rows": rows,
        "columns": columns,
        "exact_duplicate_rows": exact_dupes,
        "orphan_rows": orphan_rows,
        "orphan_unique_patients": len(orphan_patients),
        "blank_counts": dict(blanks),
        "date_formats": {k: dict(v) for k, v in date_formats.items()},
        "invalid_dates": dict(invalid_dates),
        "stop_before_start": stop_before_start,
        "metformin_variants": [
            {"code": c, "description": d, "rows": n}
            for (c, d), n in metformin_variants.most_common()
        ],
        "metformin_unique_patients": len(metformin_patients),
        "metformin_start_samples": metformin_tz_samples,
        "top_10_drug_descriptions": [
            {"description": d, "rows": n} for d, n in top_drugs.most_common(10)
        ],
    }


def _profile_observations(path: Path, patient_ids: set[str]) -> dict[str, Any]:
    blanks: Counter[str] = Counter()
    date_formats: Counter[str] = Counter()
    invalid_dates = 0
    seen_row_hashes: set[tuple[str, ...]] = set()
    exact_dupes = 0
    orphan_rows = 0
    orphan_patients: set[str] = set()
    non_numeric_typed_numeric = 0
    non_numeric_samples: list[dict[str, str]] = []
    code_units: dict[str, Counter[str]] = defaultdict(Counter)
    code_desc: dict[str, str] = {}
    hba1c_variants: Counter[tuple[str, str, str, str]] = Counter()
    hba1c_non_numeric = 0
    hba1c_min: float | None = None
    hba1c_max: float | None = None
    hba1c_patients: set[str] = set()
    hba1c_date_samples: list[str] = []
    types_seen: Counter[str] = Counter()
    rows = 0
    columns: list[str] = []

    with path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.reader(fh)
        columns = next(reader)
        idx = {col: i for i, col in enumerate(columns)}
        i_date = idx["DATE"]
        i_pat = idx["PATIENT"]
        i_code = idx["CODE"]
        i_desc = idx["DESCRIPTION"]
        i_val = idx["VALUE"]
        i_units = idx["UNITS"]
        i_type = idx["TYPE"]

        for row in reader:
            rows += 1
            tup = tuple(row)
            if tup in seen_row_hashes:
                exact_dupes += 1
            else:
                seen_row_hashes.add(tup)

            for i, col in enumerate(columns):
                if i >= len(row) or row[i] == "":
                    blanks[col] += 1

            pid = row[i_pat]
            if pid not in patient_ids:
                orphan_rows += 1
                orphan_patients.add(pid)

            dval = row[i_date]
            date_formats[classify_date_format(dval)] += 1
            if dval and not is_valid_calendar_date(dval):
                invalid_dates += 1

            code = row[i_code]
            desc = row[i_desc]
            val = row[i_val]
            units = row[i_units]
            otype = row[i_type]
            types_seen[otype] += 1

            if code not in code_desc:
                code_desc[code] = desc
            code_units[code][units or "BLANK"] += 1

            if otype == "numeric" and val != "":
                try:
                    float(val)
                except ValueError:
                    non_numeric_typed_numeric += 1
                    if len(non_numeric_samples) < 5:
                        non_numeric_samples.append(
                            {"code": code, "desc": desc, "value": val, "units": units}
                        )

            if code == "4548-4" or "a1c" in desc.lower():
                hba1c_variants[(code, desc, units or "BLANK", otype or "BLANK")] += 1
                if code == "4548-4":
                    hba1c_patients.add(pid)
                    if len(hba1c_date_samples) < 5:
                        hba1c_date_samples.append(dval)
                    try:
                        fval = float(val)
                        if hba1c_min is None or fval < hba1c_min:
                            hba1c_min = fval
                        if hba1c_max is None or fval > hba1c_max:
                            hba1c_max = fval
                    except ValueError:
                        hba1c_non_numeric += 1

    multi_unit_codes = [
        {
            "code": code,
            "description": code_desc[code],
            "units": dict(ucounts),
        }
        for code, ucounts in code_units.items()
        if len(ucounts) > 1
    ]
    multi_unit_codes.sort(key=lambda x: sum(x["units"].values()), reverse=True)

    return {
        "rows": rows,
        "columns": columns,
        "exact_duplicate_rows": exact_dupes,
        "orphan_rows": orphan_rows,
        "orphan_unique_patients": len(orphan_patients),
        "blank_counts": dict(blanks),
        "date_formats": dict(date_formats),
        "invalid_dates": invalid_dates,
        "types_seen": dict(types_seen),
        "non_numeric_when_typed_numeric": non_numeric_typed_numeric,
        "non_numeric_samples": non_numeric_samples,
        "multi_unit_codes_count": len(multi_unit_codes),
        "multi_unit_codes_top_15": multi_unit_codes[:15],
        "hba1c_variants": [
            {"code": c, "description": d, "units": u, "type": t, "rows": n}
            for (c, d, u, t), n in hba1c_variants.most_common()
        ],
        "hba1c_4548_4_unique_patients": len(hba1c_patients),
        "hba1c_4548_4_non_numeric": hba1c_non_numeric,
        "hba1c_4548_4_range": [hba1c_min, hba1c_max],
        "hba1c_4548_4_date_samples": hba1c_date_samples,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Profile raw clinical CSV files.")
    parser.add_argument(
        "--data-dir",
        type=Path,
        required=True,
        help="Path to folder containing patients.csv, conditions.csv, medications.csv, observations.csv",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional path to write full JSON profiling report.",
    )
    args = parser.parse_args()
    report = profile_dataset(args.data_dir)
    text = json.dumps(report, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + "\n", encoding="utf-8")
        print(f"Wrote profiling report to {args.out}")
    print(text)


if __name__ == "__main__":
    main()
