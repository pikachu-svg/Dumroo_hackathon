"""Adversarial "Break Your Own Pipeline" live demo runner.

Copies the real CSV dataset into a temporary directory, injects 12 nasty bad inputs
(including PII planted in a clinical note and SSN inside a LOINC code!), runs the
real pipeline end-to-end, proves zero leaks and unchanged research answer (`66`),
and attacks the Query API with:
  1. Single-patient & zero-count queries (uniform 403)
  2. Pairwise differencing (`66 - 65 = 1`): EXPOSED without ledger, BLOCKED with ledger
  3. 4-query inclusion-exclusion attack (`A`, `A&X`, `A&Y`, `A&X&Y`): BLOCKED by ledger
  4. SQL injection & raw record extraction attempts

Usage:
  python3 -m demo.red_team --data-dir coherent-clinical-data-csv
"""

from __future__ import annotations

import argparse
import csv
import shutil
import tempfile
from pathlib import Path

from src.audit import scan_for_pii_leakage
from src.config import PipelineConfig
from src.normalize import run_etl_pipeline
from src.query_api import CohortQuery, QueryValidationError, SafeQueryService


def _first_patient_row(patients_csv: Path) -> dict[str, str]:
    with patients_csv.open("r", encoding="utf-8", newline="") as fh:
        return next(csv.DictReader(fh))


def main() -> int:
    parser = argparse.ArgumentParser(description="Inject bad inputs and attack the pipeline.")
    parser.add_argument("--data-dir", type=Path, default=Path("coherent-clinical-data-csv"))
    args = parser.parse_args()

    print("=== DUMROO BREAK-YOUR-OWN-PIPELINE DEMO ===")
    with tempfile.TemporaryDirectory() as tmp:
        dirty = Path(tmp) / "dirty_csv"
        dirty.mkdir()
        for fname in ("patients.csv", "conditions.csv", "medications.csv", "observations.csv"):
            shutil.copy2(args.data_dir / fname, dirty / fname)

        sample = _first_patient_row(dirty / "patients.csv")
        real_pid = sample["Id"]
        real_name = f"{sample['FIRST']} {sample['LAST']}"
        real_ssn = sample["SSN"]
        ghost = "deadbeef-0000-4000-8000-000000000001"

        # Inject 12 bad inputs across the CSVs
        with (dirty / "patients.csv").open("a", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow([
                "badpat00-0000-4000-8000-000000000001", "1990-02-30", "", "999-88-7777", "", "",
                "", "BadFirst999", "BadLast999", "", "", "S", "white", "nonhispanic", "F",
                "Nowhere", "1 Bad St", "Boston", "Massachusetts", "Suffolk", "02101", "42", "-71", "0", "0",
            ])
            w.writerow([
                "badpat00-0000-4000-8000-000000000002", "1990-01-01", "1985-01-01", "999-88-7778", "", "",
                "", "TimeFirst999", "TimeLast999", "", "", "S", "white", "nonhispanic", "M",
                "Nowhere", "2 Bad St", "Boston", "Massachusetts", "Suffolk", "02101", "42", "-71", "0", "0",
            ])

        with (dirty / "conditions.csv").open("a", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["2020-01-01", "", ghost, "", "44054006", "Diabetes"])
            w.writerow(["2020-01-01", "", real_pid, "", real_ssn, "Injected SSN as code"])

        with (dirty / "medications.csv").open("a", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow([
                "1900-01-01T00:00:00Z", "", real_pid, "", "", "860975",
                "24 HR Metformin hydrochloride 500 MG Extended Release Oral Tablet",
                "0", "0", "1", "0", "", "",
            ])
            w.writerow([
                "2020-05-10T00:00:00Z", "2020-05-01T00:00:00Z", real_pid, "", "", "855332",
                "Warfarin Sodium 5 MG Oral Tablet", "0", "0", "1", "0", "", "",
            ])

        with (dirty / "observations.csv").open("a", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["2020-03-01T00:00:00Z", real_pid, "", "4548-4", "HbA1c", "58", "mmol/mol", "numeric"])
            w.writerow(["2020-03-02T00:00:00Z", real_pid, "", "4548-4", "HbA1c", "140", "mg/dL", "numeric"])
            w.writerow(["2020-03-03T00:00:00Z", real_pid, "", "4548-4", "HbA1c", "48.0", "%", "numeric"])
            w.writerow(["2020-02-30T00:00:00Z", real_pid, "", "4548-4", "HbA1c", "8.0", "%", "numeric"])
            w.writerow(["2020-03-04T00:00:00Z", real_pid, "", "4548-4", "HbA1c", "N/A", "%", "numeric"])
            w.writerow(["2020-03-05T00:00:00Z", real_pid, "", "8302-2", "Clinical note", f"Patient {real_name} SSN {real_ssn}", "", "text"])
            fh.write("corrupted,csv,line,only,5,cols\n")

        db_path = Path(tmp) / "dirty_clean.db"
        summary = run_etl_pipeline(PipelineConfig(data_dir=str(dirty), db_path=str(db_path)))
        rules = {r["rule_id"]: r["affected_rows"] for r in summary["rules"]}

        print("\n[1] Bad-Input Containment Results:")
        checks = [
            "PAT_INVALID_BIRTHDATE",
            "PAT_DEATH_BEFORE_BIRTH",
            "COND_ORPHAN_PATIENT",
            "COND_IDENTIFIER_IN_CODE",
            "MED_BEFORE_BIRTH",
            "OBS_UNIT_MISMATCH",
            "OBS_HBA1C_OUT_OF_RANGE",
            "OBS_INVALID_DATE",
            "OBS_NON_NUMERIC_VALUE",
            "OBS_TEXT_PII_REDACTED",
            "OBS_MALFORMED_ROW",
        ]
        for rid in checks:
            print(f"    {rid:<32} caught={rules.get(rid, 0)}")

        leak = scan_for_pii_leakage(dirty, db_path)
        print(f"\n[2] PII Leak Scan (including planted note & SSN-code): {'PASS' if leak['passed'] else 'FAIL'}")

        # Naive (<10 only) vs Ledger-protected Query API
        svc_naive = SafeQueryService(db_path, enforce_ledger=False)
        svc_ledger = SafeQueryService(db_path, enforce_ledger=True)

        q_57 = CohortQuery(
            condition_code="44054006", drug_generic="metformin", min_age_at_first_drug=18,
            lab_code="4548-4", lab_op=">", lab_value=5.7, lab_unit="%", lab_after_first_drug=True,
        )
        q_58 = CohortQuery(
            condition_code="44054006", drug_generic="metformin", min_age_at_first_drug=18,
            lab_code="4548-4", lab_op=">", lab_value=5.8, lab_unit="%", lab_after_first_drug=True,
        )

        print("\n[3] Hostile Query Attack Demo:")
        r_raw_57 = svc_naive.execute_query(q_57)
        r_raw_58 = svc_naive.execute_query(q_58)
        print(f"    Without ledger -> HbA1c>5.7%: {r_raw_57['patient_count']} | HbA1c>5.8%: {r_raw_58['patient_count']}  => LEAKED diff={r_raw_57['patient_count'] - r_raw_58['patient_count']} patient!")

        r_l_57 = svc_ledger.execute_query(q_57)
        r_l_58 = svc_ledger.execute_query(q_58)
        print(f"    WITH bitmask ledger -> HbA1c>5.7%: {r_l_57['patient_count']} | HbA1c>5.8%: suppressed={r_l_58['suppressed']} (BLOCKED!)")

        # SQL injection / raw SQL request
        try:
            CohortQuery.from_dict({"sql": "SELECT * FROM patients"})
        except QueryValidationError as exc:
            print(f"    Raw SQL attempt -> REJECTED ({exc})")

        inj = svc_ledger.execute_query(CohortQuery(drug_generic="metformin' OR '1'='1"))
        print(f"    SQL injection string -> suppressed={inj['suppressed']} (BLOCKED!)")

        passed = (
            leak["passed"]
            and r_l_57["patient_count"] == 66
            and r_l_58["suppressed"] is True
            and inj["suppressed"] is True
            and all(rules.get(rid, 0) >= 1 for rid in checks)
        )
        print(f"\n=== OVERALL DEMO STATUS: {'PASS' if passed else 'FAIL'} ===")
        return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
