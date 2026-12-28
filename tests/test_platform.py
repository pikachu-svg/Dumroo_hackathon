"""Automated correctness, privacy, date-shift invariance, and bad-input red-team tests.

Runs with either stdlib unittest OR pytest:
  python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import csv
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from src.audit import measure_ledger_utility, scan_for_pii_leakage, simulate_differencing_attack, verify_date_shift_invariance
from src.config import EXPECTED_COLUMNS, PipelineConfig
from src.normalize import normalize_calendar_date, normalize_generic_drug, parse_optional_float, run_etl_pipeline
from src.privacy import PrivacyEngine, compute_age_years, resolve_hmac_key
from src.query_api import (
    CellPartitionLedger,
    CohortQuery,
    QueryValidationError,
    SafeQueryService,
    make_http_handler,
)
from src.verify import verify_against_raw_csvs
from http.server import ThreadingHTTPServer


def _write_csv(path: Path, filename: str, rows: list[dict[str, str]]) -> None:
    cols = EXPECTED_COLUMNS[filename]
    with (path / filename).open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=cols)
        writer.writeheader()
        for r in rows:
            writer.writerow({c: r.get(c, "") for c in cols})


def _make_patient(pid: str, birth: str, death: str = "", gender: str = "F", state: str = "Massachusetts", ssn_num: int = 1) -> dict[str, str]:
    return {
        "Id": pid,
        "BIRTHDATE": birth,
        "DEATHDATE": death,
        "SSN": f"999-11-{ssn_num:04d}",
        "DRIVERS": f"S999{ssn_num:05d}",
        "PASSPORT": f"X999{ssn_num:05d}X",
        "PREFIX": "Ms.",
        "FIRST": f"AliceTest{ssn_num}",
        "LAST": f"SmithTest{ssn_num}",
        "SUFFIX": "",
        "MAIDEN": "",
        "MARITAL": "S",
        "RACE": "white",
        "ETHNICITY": "nonhispanic",
        "GENDER": gender,
        "BIRTHPLACE": "Boston MA US",
        "ADDRESS": f"{ssn_num} Secret Lane",
        "CITY": "Boston",
        "STATE": state,
        "COUNTY": "Suffolk County",
        "ZIP": "02101",
        "LAT": "42.3601",
        "LON": "-71.0589",
        "HEALTHCARE_EXPENSES": "1000.0",
        "HEALTHCARE_COVERAGE": "500.0",
    }


class TestNormalizationUnit(unittest.TestCase):
    def test_calendar_date_truncates_without_timezone_shift(self) -> None:
        d, trunc, err = normalize_calendar_date("2020-05-10T23:59:59Z")
        self.assertEqual((d, trunc, err), ("2020-05-10", True, None))

        d2, trunc2, err2 = normalize_calendar_date("2020-05-11T00:00:01+05:30")
        self.assertEqual((d2, trunc2, err2), ("2020-05-11", True, None))

    def test_impossible_dates_rejected(self) -> None:
        for bad in ("2020-02-30", "2021-02-29", "2021-13-01", "not-a-date", "1799-01-01"):
            d, _, err = normalize_calendar_date(bad)
            self.assertIsNone(d)
            self.assertIsNotNone(err)

    def test_generic_drug_normalization(self) -> None:
        self.assertEqual(
            normalize_generic_drug("24 HR Metformin hydrochloride 500 MG Extended Release Oral Tablet"),
            "metformin",
        )
        self.assertEqual(
            normalize_generic_drug("amLODIPine 2.5 MG Oral Tablet"),
            "amlodipine",
        )
        self.assertEqual(
            normalize_generic_drug("Warfarin Sodium 5 MG Oral Tablet"),
            "warfarin",
        )
        self.assertEqual(
            normalize_generic_drug("1 ML Epoetin Alfa 4000 UNT/ML Injection [Epogen]"),
            "epoetin alfa",
        )
        self.assertEqual(
            normalize_generic_drug("Acetaminophen 300 MG / HYDROcodone Bitartrate 5 MG Oral Tablet"),
            "acetaminophen / hydrocodone",
        )
        self.assertEqual(
            normalize_generic_drug("3 ML Amiodarone hydrocholoride 50 MG/ML Prefilled Syringe"),
            "amiodarone",
        )

    def test_age_calculation_leap_year(self) -> None:
        self.assertEqual(compute_age_years("2000-02-29", "2018-02-28"), 17)
        self.assertEqual(compute_age_years("2000-02-29", "2018-03-01"), 18)
        self.assertEqual(compute_age_years("2000-06-15", "2018-06-14"), 17)
        self.assertEqual(compute_age_years("2000-06-15", "2018-06-15"), 18)


class TestBoundaryCorrectness(unittest.TestCase):
    """Hand-verified synthetic cohort testing every single boundary rule."""

    def test_research_question_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "csv"
            data.mkdir()
            db = Path(tmp) / "clean.db"

            # Build 12 valid matching patients + 6 excluded edge-case patients
            # (using k_threshold=10 so valid count=12 is NOT suppressed!)
            patients = []
            conditions = []
            meds = []
            obs = []

            # 1..10: straightforward matches (including diagnosis AFTER metformin start)
            for i in range(1, 11):
                pid = f"00000000-0000-4000-8000-{i:012d}"
                patients.append(_make_patient(pid, "1980-01-01", ssn_num=i))
                cond_date = "2022-01-01" if i == 10 else "2015-01-01"  # i=10 diagnosed AFTER med
                conditions.append({"START": cond_date, "PATIENT": pid, "ENCOUNTER": f"10000000-0000-4000-8000-{i:012d}", "CODE": "44054006", "DESCRIPTION": "Diabetes"})
                # Two metformin rows: earliest is 2020-05-10
                meds.append({"START": "2021-01-01T09:00:00Z", "PATIENT": pid, "PAYER": f"20000000-0000-4000-8000-{i:012d}", "ENCOUNTER": f"10000000-0000-4000-8000-{i:012d}", "CODE": "860975", "DESCRIPTION": "24 HR Metformin hydrochloride 500 MG Extended Release Oral Tablet"})
                meds.append({"START": "2020-05-10T23:59:59Z", "PATIENT": pid, "PAYER": f"20000000-0000-4000-8000-{i:012d}", "ENCOUNTER": f"10000000-0000-4000-8000-{i:012d}", "CODE": "860975", "DESCRIPTION": "24 HR Metformin hydrochloride 500 MG Extended Release Oral Tablet"})
                obs.append({"DATE": "2020-05-11T00:00:01Z", "PATIENT": pid, "ENCOUNTER": f"10000000-0000-4000-8000-{i:012d}", "CODE": "4548-4", "DESCRIPTION": "HbA1c", "VALUE": "5.8", "UNITS": "%", "TYPE": "numeric"})

            # 11: EXACTLY 18 on metformin start date -> INCLUDE
            p11 = "00000000-0000-4000-8000-000000000011"
            patients.append(_make_patient(p11, "2002-05-10", ssn_num=11))
            conditions.append({"START": "2019-01-01", "PATIENT": p11, "CODE": "44054006", "DESCRIPTION": "Diabetes"})
            meds.append({"START": "2020-05-10T08:00:00Z", "PATIENT": p11, "CODE": "860975", "DESCRIPTION": "24 HR Metformin hydrochloride 500 MG Extended Release Oral Tablet"})
            obs.append({"DATE": "2020-05-11T08:00:00Z", "PATIENT": p11, "CODE": "4548-4", "DESCRIPTION": "HbA1c", "VALUE": "6.5", "UNITS": "%", "TYPE": "numeric"})

            # 12: Leap-day birthday (2000-02-29), starts metformin 2018-03-01 (age 18) -> INCLUDE
            p12 = "00000000-0000-4000-8000-000000000012"
            patients.append(_make_patient(p12, "2000-02-29", ssn_num=12))
            conditions.append({"START": "2017-01-01", "PATIENT": p12, "CODE": "44054006", "DESCRIPTION": "Diabetes"})
            meds.append({"START": "2018-03-01T10:00:00Z", "PATIENT": p12, "CODE": "860975", "DESCRIPTION": "24 HR Metformin hydrochloride 500 MG Extended Release Oral Tablet"})
            obs.append({"DATE": "2018-03-02T10:00:00Z", "PATIENT": p12, "CODE": "4548-4", "DESCRIPTION": "HbA1c", "VALUE": "7.2", "UNITS": "%", "TYPE": "numeric"})

            # EXCLUDED 13: 17 years 364 days on metformin start -> EXCLUDE
            p13 = "00000000-0000-4000-8000-000000000013"
            patients.append(_make_patient(p13, "2002-05-11", ssn_num=13))
            conditions.append({"START": "2019-01-01", "PATIENT": p13, "CODE": "44054006", "DESCRIPTION": "Diabetes"})
            meds.append({"START": "2020-05-10T08:00:00Z", "PATIENT": p13, "CODE": "860975", "DESCRIPTION": "24 HR Metformin hydrochloride 500 MG Extended Release Oral Tablet"})
            obs.append({"DATE": "2020-06-01T08:00:00Z", "PATIENT": p13, "CODE": "4548-4", "DESCRIPTION": "HbA1c", "VALUE": "8.0", "UNITS": "%", "TYPE": "numeric"})

            # EXCLUDED 14: HbA1c > 5.7 only on SAME calendar day (later hour) -> EXCLUDE
            p14 = "00000000-0000-4000-8000-000000000014"
            patients.append(_make_patient(p14, "1980-01-01", ssn_num=14))
            conditions.append({"START": "2015-01-01", "PATIENT": p14, "CODE": "44054006", "DESCRIPTION": "Diabetes"})
            meds.append({"START": "2020-05-10T01:00:00Z", "PATIENT": p14, "CODE": "860975", "DESCRIPTION": "24 HR Metformin hydrochloride 500 MG Extended Release Oral Tablet"})
            obs.append({"DATE": "2020-05-10T23:59:00Z", "PATIENT": p14, "CODE": "4548-4", "DESCRIPTION": "HbA1c", "VALUE": "9.0", "UNITS": "%", "TYPE": "numeric"})

            # EXCLUDED 15: HbA1c exactly 5.7 (not strictly above) -> EXCLUDE
            p15 = "00000000-0000-4000-8000-000000000015"
            patients.append(_make_patient(p15, "1980-01-01", ssn_num=15))
            conditions.append({"START": "2015-01-01", "PATIENT": p15, "CODE": "44054006", "DESCRIPTION": "Diabetes"})
            meds.append({"START": "2020-05-10T08:00:00Z", "PATIENT": p15, "CODE": "860975", "DESCRIPTION": "24 HR Metformin hydrochloride 500 MG Extended Release Oral Tablet"})
            obs.append({"DATE": "2020-05-15T08:00:00Z", "PATIENT": p15, "CODE": "4548-4", "DESCRIPTION": "HbA1c", "VALUE": "5.7", "UNITS": "%", "TYPE": "numeric"})

            # EXCLUDED 16: Prediabetes (15777000) only, NOT 44054006 -> EXCLUDE
            p16 = "00000000-0000-4000-8000-000000000016"
            patients.append(_make_patient(p16, "1980-01-01", ssn_num=16))
            conditions.append({"START": "2015-01-01", "PATIENT": p16, "CODE": "15777000", "DESCRIPTION": "Prediabetes"})
            meds.append({"START": "2020-05-10T08:00:00Z", "PATIENT": p16, "CODE": "860975", "DESCRIPTION": "24 HR Metformin hydrochloride 500 MG Extended Release Oral Tablet"})
            obs.append({"DATE": "2020-05-15T08:00:00Z", "PATIENT": p16, "CODE": "4548-4", "DESCRIPTION": "HbA1c", "VALUE": "7.5", "UNITS": "%", "TYPE": "numeric"})

            # EXCLUDED 17: Leap-day birthday (2000-02-29), starts metformin 2018-02-28 (age 17) -> EXCLUDE
            p17 = "00000000-0000-4000-8000-000000000017"
            patients.append(_make_patient(p17, "2000-02-29", ssn_num=17))
            conditions.append({"START": "2017-01-01", "PATIENT": p17, "CODE": "44054006", "DESCRIPTION": "Diabetes"})
            meds.append({"START": "2018-02-28T10:00:00Z", "PATIENT": p17, "CODE": "860975", "DESCRIPTION": "24 HR Metformin hydrochloride 500 MG Extended Release Oral Tablet"})
            obs.append({"DATE": "2018-03-05T10:00:00Z", "PATIENT": p17, "CODE": "4548-4", "DESCRIPTION": "HbA1c", "VALUE": "7.2", "UNITS": "%", "TYPE": "numeric"})

            _write_csv(data, "patients.csv", patients)
            _write_csv(data, "conditions.csv", conditions)
            _write_csv(data, "medications.csv", meds)
            _write_csv(data, "observations.csv", obs)

            # Verify date shifting does NOT change exact answer (12)
            inv = verify_date_shift_invariance(data)
            self.assertTrue(inv["passed"], f"Invariance failed: {inv}")
            self.assertEqual(inv["unshifted_research_count"], 12)
            self.assertEqual(inv["shifted_research_count"], 12)

            # Verify zero PII leakage
            run_etl_pipeline(PipelineConfig(data_dir=str(data), db_path=str(db), enable_date_shift=True))
            leak = scan_for_pii_leakage(data, db)
            self.assertTrue(leak["passed"], f"PII leak detected: {leak}")


class TestBadInputsRedTeam(unittest.TestCase):
    """Break-your-own-pipeline tests covering 7 distinct failure/attack scenarios."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.data = Path(self._tmp.name) / "bad_csv"
        self.data.mkdir()
        self.db = Path(self._tmp.name) / "bad.db"

        patients = []
        conditions = []
        meds = []
        obs = []

        # 12 valid patients so base query count stays >= 10
        for i in range(1, 13):
            pid = f"aaaaaaaa-0000-4000-8000-{i:012d}"
            patients.append(_make_patient(pid, "1975-01-01", gender="F" if i <= 11 else "M", ssn_num=i))
            conditions.append({"START": "2015-01-01", "PATIENT": pid, "CODE": "44054006", "DESCRIPTION": "Diabetes"})
            meds.append({"START": "2019-01-01T09:00:00Z", "PATIENT": pid, "CODE": "860975", "DESCRIPTION": "24 HR Metformin hydrochloride 500 MG Extended Release Oral Tablet"})
            obs.append({"DATE": "2019-06-01T09:00:00Z", "PATIENT": pid, "CODE": "4548-4", "DESCRIPTION": "HbA1c", "VALUE": f"{6.0 + (i * 0.1):.1f}", "UNITS": "%", "TYPE": "numeric"})

        # BAD INPUT 1: Patient with DEATHDATE < BIRTHDATE
        patients.append(_make_patient("bbbbbbbb-0000-4000-8000-000000000001", "1990-01-01", death="1980-01-01", ssn_num=901))
        # BAD INPUT 2: Patient with impossible BIRTHDATE (Feb 30)
        patients.append(_make_patient("bbbbbbbb-0000-4000-8000-000000000002", "1990-02-30", ssn_num=902))

        p1 = "aaaaaaaa-0000-4000-8000-000000000001"
        # BAD INPUT 3: Orphan patient records across conditions, medications, observations
        ghost = "ffffffff-ffff-4fff-8fff-ffffffffffff"
        conditions.append({"START": "2020-01-01", "PATIENT": ghost, "CODE": "44054006", "DESCRIPTION": "Diabetes"})
        meds.append({"START": "2020-01-01T00:00:00Z", "PATIENT": ghost, "CODE": "860975", "DESCRIPTION": "Metformin 500 MG Oral Tablet"})
        obs.append({"DATE": "2020-01-01T00:00:00Z", "PATIENT": ghost, "CODE": "4548-4", "DESCRIPTION": "HbA1c", "VALUE": "8.5", "UNITS": "%", "TYPE": "numeric"})

        # BAD INPUT 4: Wrong unit on HbA1c (mmol/mol and mg/dL)
        obs.append({"DATE": "2020-02-01T00:00:00Z", "PATIENT": p1, "CODE": "4548-4", "DESCRIPTION": "HbA1c", "VALUE": "58", "UNITS": "mmol/mol", "TYPE": "numeric"})
        obs.append({"DATE": "2020-02-02T00:00:00Z", "PATIENT": p1, "CODE": "4548-4", "DESCRIPTION": "HbA1c", "VALUE": "140", "UNITS": "mg/dL", "TYPE": "numeric"})

        # BAD INPUT 5: Impossible observation date, non-numeric value, & out-of-range HbA1c
        obs.append({"DATE": "2020-02-30T00:00:00Z", "PATIENT": p1, "CODE": "4548-4", "DESCRIPTION": "HbA1c", "VALUE": "7.0", "UNITS": "%", "TYPE": "numeric"})
        obs.append({"DATE": "2020-03-01T00:00:00Z", "PATIENT": p1, "CODE": "4548-4", "DESCRIPTION": "HbA1c", "VALUE": "N/A", "UNITS": "%", "TYPE": "numeric"})
        obs.append({"DATE": "2020-03-02T00:00:00Z", "PATIENT": p1, "CODE": "4548-4", "DESCRIPTION": "HbA1c", "VALUE": "999.0", "UNITS": "%", "TYPE": "numeric"})

        # BAD INPUT 6: Exact duplicate observation row + STOP < START medication
        obs.append(dict(obs[0]))
        meds.append({"START": "2020-05-10T00:00:00Z", "STOP": "2020-05-01T00:00:00Z", "PATIENT": p1, "CODE": "855332", "DESCRIPTION": "Warfarin Sodium 5 MG Oral Tablet"})

        _write_csv(self.data, "patients.csv", patients)
        _write_csv(self.data, "conditions.csv", conditions)
        _write_csv(self.data, "medications.csv", meds)
        _write_csv(self.data, "observations.csv", obs)

        self.summary = run_etl_pipeline(PipelineConfig(data_dir=str(self.data), db_path=str(self.db)))
        self.service = SafeQueryService(self.db)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_bad_rows_quarantined_with_exact_reasons(self) -> None:
        rules = {r["rule_id"]: r["affected_rows"] for r in self.service.get_rule_impact()}
        self.assertEqual(rules.get("PAT_DEATH_BEFORE_BIRTH"), 1)
        self.assertEqual(rules.get("PAT_INVALID_BIRTHDATE"), 1)
        self.assertEqual(rules.get("COND_ORPHAN_PATIENT"), 1)
        self.assertEqual(rules.get("MED_ORPHAN_PATIENT"), 1)
        self.assertEqual(rules.get("OBS_ORPHAN_PATIENT"), 1)
        self.assertEqual(rules.get("OBS_UNIT_MISMATCH"), 2)
        self.assertEqual(rules.get("OBS_INVALID_DATE"), 1)
        self.assertEqual(rules.get("OBS_NON_NUMERIC_VALUE"), 1)
        self.assertEqual(rules.get("OBS_HBA1C_OUT_OF_RANGE"), 1)
        self.assertEqual(rules.get("OBS_EXACT_DUPLICATE"), 1)
        self.assertEqual(rules.get("MED_STOP_BEFORE_START_FLAGGED"), 1)
        # Valid cohort count must be completely unaffected by all bad rows
        self.assertEqual(self.service.answer_research_question()["patient_count"], 12)

    def test_singling_out_and_zero_count_uniformly_suppressed(self) -> None:
        # Matches exactly 1 male patient -> suppressed
        r1 = self.service.execute_query(CohortQuery(condition_code="44054006", gender="M"))
        # Matches 0 patients -> suppressed identically (prevents 0 vs 1..9 side channel)
        r0 = self.service.execute_query(CohortQuery(condition_code="999999999"))
        self.assertTrue(r1["suppressed"])
        self.assertIsNone(r1["patient_count"])
        self.assertTrue(r0["suppressed"])
        self.assertIsNone(r0["patient_count"])
        self.assertEqual(r1["reason"], r0["reason"])

    def test_sql_injection_and_raw_record_requests_blocked(self) -> None:
        with self.assertRaises(QueryValidationError):
            CohortQuery.from_dict({"sql": "SELECT * FROM patients"})
        with self.assertRaises(QueryValidationError):
            CohortQuery.from_dict({"patient_id": "abc"})
        with self.assertRaises(QueryValidationError):
            CohortQuery.from_dict({"lab_code": "4548-4", "lab_op": ">; DROP TABLE patients;--", "lab_value": 5})
        with self.assertRaises(QueryValidationError):
            CohortQuery.from_dict({"lab_code": "4548-4", "lab_unit": "mg/dL", "lab_op": ">", "lab_value": 5})

        # Parameterized injection string safely returns suppressed (0 matches), never leaks rows
        inj = self.service.execute_query(CohortQuery(drug_generic="metformin' OR '1'='1"))
        self.assertTrue(inj["suppressed"])

    def test_http_api_blocks_raw_endpoints_and_suppresses_small_cells(self) -> None:
        """Exercise the real HTTP request handler in-process (works even without TCP socket permission)."""
        import io

        handler_cls = make_http_handler(self.service)

        def call_handler(raw_request: bytes) -> tuple[int, dict]:
            rfile = io.BytesIO(raw_request)
            wfile = io.BytesIO()
            h = handler_cls.__new__(handler_cls)
            h.rfile = rfile
            h.wfile = wfile
            h.client_address = ("127.0.0.1", 12345)
            h.request_version = "HTTP/1.1"
            h.command = ""
            h.path = ""
            h.headers = {}
            h.raw_requestline = rfile.readline()
            h.parse_request()
            if h.command == "GET":
                h.do_GET()
            elif h.command == "POST":
                h.do_POST()
            raw_resp = wfile.getvalue().decode("utf-8")
            head, body = raw_resp.split("\r\n\r\n", 1)
            status = int(head.splitlines()[0].split()[1])
            return status, json.loads(body)

        # 1. Research question -> 200 OK, count=12
        status, body = call_handler(b"GET /api/v1/research-question HTTP/1.1\r\nHost: localhost\r\n\r\n")
        self.assertEqual(status, 200)
        self.assertEqual(body["patient_count"], 12)

        # 2. Raw patients endpoint -> 403 Forbidden
        status, body = call_handler(b"GET /api/v1/patients HTTP/1.1\r\nHost: localhost\r\n\r\n")
        self.assertEqual(status, 403)

        # 3. Singling-out POST query -> 403 Forbidden (suppressed)
        payload = json.dumps({"condition_code": "44054006", "gender": "M"}).encode("utf-8")
        req = (
            b"POST /api/v1/query HTTP/1.1\r\nHost: localhost\r\n"
            b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii")
            + payload
        )
        status, body = call_handler(req)
        self.assertEqual(status, 403)
        self.assertTrue(body["suppressed"])
        self.assertIsNone(body["patient_count"])

        # 4. Forbidden SQL POST query -> 400 Bad Request
        sql_payload = json.dumps({"sql": "SELECT * FROM patients"}).encode("utf-8")
        sql_req = (
            b"POST /api/v1/query HTTP/1.1\r\nHost: localhost\r\n"
            b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(sql_payload)}\r\n\r\n".encode("ascii")
            + sql_payload
        )
        status, _ = call_handler(sql_req)
        self.assertEqual(status, 400)

    def test_pii_leak_scanner_zero_leaks_even_with_bad_patients(self) -> None:
        leak = scan_for_pii_leakage(self.data, self.db)
        self.assertTrue(leak["passed"], f"Leak scanner caught issue: {leak}")

    def test_differencing_attack_simulator_detects_single_patient_isolation(self) -> None:
        # Patients 1..12 have HbA1c 6.1, 6.2, ..., 7.2 — so >6.0 (12) minus >6.1 (11) = 1!
        sim = simulate_differencing_attack(self.db, k_threshold=10)
        self.assertTrue(sim["attack_demonstrated"])
        self.assertGreaterEqual(sim["single_patient_isolations_found"], 1)

    def test_double_programming_verifier_matches(self) -> None:
        res = verify_against_raw_csvs(self.data, self.db)
        self.assertTrue(res["passed"], f"Verifier mismatch: {res}")
        self.assertEqual(res["independent_raw_csv_count"], 12)
        self.assertEqual(res["clean_db_pipeline_count"], 12)

    def test_combined_condition_drug_and_demographic_param_order(self) -> None:
        # Regression test: previously demographic WHERE params were appended before JOIN condition_code!
        res = self.service.execute_query(
            CohortQuery(condition_code="44054006", drug_generic="metformin", gender="F", state="Massachusetts")
        )
        self.assertFalse(res["suppressed"])
        self.assertEqual(res["patient_count"], 11)

    def test_rounded_catalogue_hides_small_cells(self) -> None:
        cat = self.service.get_rounded_catalogue("diagnoses")
        self.assertTrue(any(item["code"] == "44054006" and item["patient_count_floor"] == 10 for item in cat))


class TestV2HardeningAndLedger(unittest.TestCase):
    """Tests for v2 upgrades inspired by adversarial & privacy auditing."""

    def test_cell_partition_ledger_blocks_pairwise_complement_and_inclusion_exclusion(self) -> None:
        # 50-patient universe, k=10
        ledger = CellPartitionLedger(universe_size=50, k_threshold=10)
        # 1. Pairwise subtraction: 20 allowed, 19 (subset) creates size-1 atom -> BLOCKED
        q20 = (1 << 20) - 1
        q19 = (1 << 19) - 1
        self.assertTrue(ledger.check_and_commit(q20))
        self.assertTrue(ledger.check_and_commit(q20))  # idempotent replay allowed
        self.assertFalse(ledger.check_and_commit(q19))  # blocked!

        # 2. Complement attack: 45 leaves 5 < 10 outside -> BLOCKED
        ledger2 = CellPartitionLedger(universe_size=50, k_threshold=10)
        self.assertFalse(ledger2.check_and_commit((1 << 45) - 1))

        # 3. 4-query inclusion-exclusion attack: A=[0..29] (30), X=[0..14] (15), Y=[12..26] (15)
        #    |A & X & Y| = |[12..14]| = 3 < 10 -> 3rd query splits atom below 10 -> BLOCKED!
        ledger3 = CellPartitionLedger(universe_size=50, k_threshold=10)
        a_mask = (1 << 30) - 1
        x_mask = (1 << 15) - 1
        y_mask = ((1 << 15) - 1) << 12
        self.assertTrue(ledger3.check_and_commit(a_mask))   # splits into 30, 20
        self.assertTrue(ledger3.check_and_commit(x_mask))   # splits into 15, 15, 20
        self.assertFalse(ledger3.check_and_commit(y_mask))  # would expose |12..14|=3 -> BLOCKED!

    def test_protein_mislabel_shared_ssn_text_pii_and_waveform_suppression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "csv"
            data.mkdir()
            db = Path(tmp) / "clean.db"

            patients = [
                _make_patient(f"11111111-0000-4000-8000-{i:012d}", "1980-01-01", ssn_num=i)
                for i in range(1, 13)
            ]
            # Share patient 1's SSN with patient 12
            patients[11]["SSN"] = patients[0]["SSN"]

            p1 = patients[0]["Id"]
            p1_name = f"{patients[0]['FIRST']} {patients[0]['LAST']}"
            p1_ssn_dashless = patients[0]["SSN"].replace("-", "")

            obs = [
                # 2885-2 Total Protein: one normal (6.8) and one mislabeled g/L (68.6 -> 6.86)
                {"DATE": "2020-01-01T00:00:00Z", "PATIENT": p1, "CODE": "2885-2", "DESCRIPTION": "Total Protein", "VALUE": "6.8", "UNITS": "g/dL", "TYPE": "numeric"},
                {"DATE": "2020-01-02T00:00:00Z", "PATIENT": p1, "CODE": "2885-2", "DESCRIPTION": "Total Protein", "VALUE": "68.6", "UNITS": "g/dL", "TYPE": "numeric"},
                # PII planted inside free-text note (full name + dashless SSN)
                {"DATE": "2020-01-03T00:00:00Z", "PATIENT": p1, "CODE": "8302-2", "DESCRIPTION": "Note", "VALUE": f"Seen {p1_name} id {p1_ssn_dashless}", "UNITS": "", "TYPE": "text"},
                # SSN planted inside observation CODE
                {"DATE": "2020-01-04T00:00:00Z", "PATIENT": p1, "CODE": patients[0]["SSN"], "DESCRIPTION": "BadCode", "VALUE": "1.0", "UNITS": "", "TYPE": "text"},
                # Unique >200-char ECG waveform
                {"DATE": "2020-01-05T00:00:00Z", "PATIENT": p1, "CODE": "29303009", "DESCRIPTION": "ECG", "VALUE": "W" * 350, "UNITS": "", "TYPE": "text"},
                # Rare free-text note held by only 1 patient (<10)
                {"DATE": "2020-01-06T00:00:00Z", "PATIENT": p1, "CODE": "69453-9", "DESCRIPTION": "Cause", "VALUE": "ultra rare clinical string", "UNITS": "", "TYPE": "text"},
            ]
            # Common text value held by all 12 patients (>=10) -> should be KEPT
            for p in patients:
                obs.append({"DATE": "2020-02-01T00:00:00Z", "PATIENT": p["Id"], "CODE": "72166-2", "DESCRIPTION": "Smoking status", "VALUE": "Never smoker", "UNITS": "", "TYPE": "text"})

            _write_csv(data, "patients.csv", patients)
            _write_csv(data, "conditions.csv", [])
            _write_csv(data, "medications.csv", [])
            _write_csv(data, "observations.csv", obs)

            summary = run_etl_pipeline(PipelineConfig(data_dir=str(data), db_path=str(db)))
            rules = {r["rule_id"]: r["affected_rows"] for r in summary["rules"]}
            self.assertEqual(rules.get("PAT_SHARED_SSN_FLAGGED"), 2)
            self.assertEqual(rules.get("OBS_UNIT_MISLABELLED_2885-2"), 1)
            self.assertEqual(rules.get("OBS_IDENTIFIER_IN_CODE"), 1)
            self.assertEqual(rules.get("OBS_TEXT_PII_REDACTED"), 1)
            self.assertEqual(rules.get("OBS_TEXT_TOO_LONG_SUPPRESSED"), 1)
            self.assertEqual(rules.get("OBS_TEXT_SUPPRESSED_RARE"), 1)

            # Verify numeric repair values AND rare text redacted while common text kept
            import sqlite3
            conn = sqlite3.connect(str(db))
            prot_vals = sorted(r[0] for r in conn.execute("SELECT value_numeric FROM observations WHERE code='2885-2'").fetchall())
            self.assertEqual(prot_vals, [6.8, 6.86])
            smoking_kept = conn.execute("SELECT COUNT(*) FROM observations WHERE code='72166-2' AND value_text='Never smoker'").fetchone()[0]
            self.assertEqual(smoking_kept, 12)
            rare_null = conn.execute("SELECT value_text FROM observations WHERE code='69453-9'").fetchone()[0]
            self.assertIsNone(rare_null)
            conn.close()

            # Leak scanner must pass with 0 leaks even with planted PII & dashless SSN
            leak = scan_for_pii_leakage(data, db)
            self.assertTrue(leak["passed"], f"Leak scanner failed: {leak}")

    def test_non_finite_numbers_and_surrogates_rejected(self) -> None:
        # CSV float parser rejects NaN, inf, -inf
        for bad in ("NaN", "nan", "inf", "-inf", "1e999"):
            val, err = parse_optional_float(bad)
            self.assertIsNone(val)
            self.assertIsNotNone(err)

        # Query API rejects NaN, Infinity, 1e999, and lone UTF-16 surrogates
        for bad_val in ("NaN", "Infinity", "-Infinity", "1e999", float("nan"), float("inf")):
            with self.assertRaises(QueryValidationError):
                CohortQuery.from_dict({"lab_code": "4548-4", "lab_op": ">", "lab_value": bad_val})
        with self.assertRaises(QueryValidationError):
            CohortQuery.from_dict({"condition_code": "44054006\ud800"})

    def test_verify_masks_counts_below_k(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "small"
            data.mkdir()
            db = Path(tmp) / "small.db"
            # Only 2 matching patients (< 10) -> verify must mask raw counts!
            patients = [_make_patient(f"22222222-0000-4000-8000-{i:012d}", "1980-01-01", ssn_num=i) for i in (1, 2)]
            conds = [{"START": "2018-01-01", "PATIENT": p["Id"], "CODE": "44054006", "DESCRIPTION": "Diabetes"} for p in patients]
            meds = [{"START": "2020-01-01T00:00:00Z", "PATIENT": p["Id"], "CODE": "860975", "DESCRIPTION": "Metformin 500 MG Oral Tablet"} for p in patients]
            obs = [{"DATE": "2020-02-01T00:00:00Z", "PATIENT": p["Id"], "CODE": "4548-4", "DESCRIPTION": "HbA1c", "VALUE": "7.0", "UNITS": "%", "TYPE": "numeric"} for p in patients]
            _write_csv(data, "patients.csv", patients)
            _write_csv(data, "conditions.csv", conds)
            _write_csv(data, "medications.csv", meds)
            _write_csv(data, "observations.csv", obs)
            run_etl_pipeline(PipelineConfig(data_dir=str(data), db_path=str(db)))
            res = verify_against_raw_csvs(data, db)
            self.assertTrue(res["passed"])
            self.assertEqual(res["independent_raw_csv_count"], "<10 (suppressed)")
            self.assertEqual(res["clean_db_pipeline_count"], "<10 (suppressed)")


if __name__ == "__main__":
    unittest.main()
