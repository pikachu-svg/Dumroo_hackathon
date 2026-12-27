"""Module 5: Privacy-guarded cohort count Query API.

Safety guarantees:
- Read-only SQLite connection (`mode=ro`); never mutates the database.
- Returns aggregate patient counts ONLY — never individual records, IDs, dates, or raw SQL.
- All SQL filters are parameterized (immune to SQL injection).
- Strict k-anonymity small-cell suppression: ANY count strictly below `k_threshold`
  (default 10), INCLUDING 0, returns a uniform suppressed response so attackers cannot
  distinguish 0 from 1..9.
- Built on Python stdlib `http.server` so judges need zero external packages to run it.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from src.config import (
    DIABETES_SNOMED_CODE,
    EXPECTED_CANONICAL_UNIT,
    HBA1C_DEFAULT_THRESHOLD,
    HBA1C_EXPECTED_UNIT,
    HBA1C_LOINC_CODE,
    K_ANONYMITY_THRESHOLD,
    METFORMIN_KEYWORD,
    MIN_ADULT_AGE,
)

ALLOWED_OPS: dict[str, str] = {
    ">": ">",
    ">=": ">=",
    "<": "<",
    "<=": "<=",
    "=": "=",
}

# Exact completed-years age in SQLite (calendar-date comparison, leap-year safe):
#   (strftime('%Y', target) - strftime('%Y', birth))
#   - (strftime('%m-%d', target) < strftime('%m-%d', birth))
_AGE_EXPR = (
    "(CAST(strftime('%Y', {target}) AS INTEGER) - CAST(strftime('%Y', {birth}) AS INTEGER) "
    "- (strftime('%m-%d', {target}) < strftime('%m-%d', {birth})))"
)


class QueryValidationError(ValueError):
    """Raised when a query violates schema, unit, or safety rules."""


@dataclass(frozen=True)
class CohortQuery:
    condition_code: str | None = None
    drug_generic: str | None = None
    drug_code: str | None = None
    lab_code: str | None = None
    lab_op: str | None = None
    lab_value: float | None = None
    lab_unit: str | None = None
    lab_after_first_drug: bool = False
    min_age_at_first_drug: int | None = None
    max_age_at_first_drug: int | None = None
    gender: str | None = None
    race: str | None = None
    ethnicity: str | None = None
    state: str | None = None
    extra_note: str | None = field(default=None)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "CohortQuery":
        # Explicitly reject attempts to request individual rows or raw SQL
        forbidden = {"sql", "query", "raw", "patient_id", "id", "ssn", "name", "select", "columns", "return_rows"}
        bad_keys = sorted(forbidden.intersection({str(k).lower() for k in payload.keys()}))
        if bad_keys:
            raise QueryValidationError(
                f"Forbidden parameters rejected (aggregate counts only): {bad_keys}"
            )

        lab_op = payload.get("lab_op")
        if lab_op is not None and str(lab_op) not in ALLOWED_OPS:
            raise QueryValidationError(
                f"Invalid lab_op '{lab_op}'. Allowed: {sorted(ALLOWED_OPS)}"
            )

        lab_value_raw = payload.get("lab_value")
        lab_value: float | None = None
        if lab_value_raw is not None:
            try:
                lab_value = float(lab_value_raw)
            except (TypeError, ValueError) as exc:
                raise QueryValidationError(f"lab_value must be numeric, got {lab_value_raw!r}") from exc

        lab_code = _clean_str(payload.get("lab_code"))
        lab_unit = _clean_str(payload.get("lab_unit"))
        if lab_code and lab_unit:
            expected = EXPECTED_CANONICAL_UNIT.get(lab_code)
            if expected and lab_unit != expected:
                raise QueryValidationError(
                    f"Unit mismatch for LOINC {lab_code}: got '{lab_unit}', canonical unit is '{expected}'"
                )

        if (lab_op is not None or lab_value is not None) and not (lab_code and lab_op and lab_value is not None):
            raise QueryValidationError(
                "Numeric lab filter requires lab_code, lab_op, and lab_value together."
            )

        min_age = _clean_opt_int(payload.get("min_age_at_first_drug"), "min_age_at_first_drug")
        max_age = _clean_opt_int(payload.get("max_age_at_first_drug"), "max_age_at_first_drug")
        if (min_age is not None or max_age is not None or payload.get("lab_after_first_drug")) and not (
            _clean_str(payload.get("drug_generic")) or _clean_str(payload.get("drug_code"))
        ):
            raise QueryValidationError(
                "Age-at-first-drug and lab_after_first_drug require drug_generic or drug_code."
            )

        return cls(
            condition_code=_clean_str(payload.get("condition_code")),
            drug_generic=_clean_lower(payload.get("drug_generic")),
            drug_code=_clean_str(payload.get("drug_code")),
            lab_code=lab_code,
            lab_op=str(lab_op) if lab_op is not None else None,
            lab_value=lab_value,
            lab_unit=lab_unit,
            lab_after_first_drug=bool(payload.get("lab_after_first_drug", False)),
            min_age_at_first_drug=min_age,
            max_age_at_first_drug=max_age,
            gender=_clean_str(payload.get("gender")),
            race=_clean_lower(payload.get("race")),
            ethnicity=_clean_lower(payload.get("ethnicity")),
            state=_clean_str(payload.get("state")),
        )


def _clean_str(val: Any) -> str | None:
    if val is None:
        return None
    s = str(val).strip()
    return s if s else None


def _clean_lower(val: Any) -> str | None:
    s = _clean_str(val)
    return s.lower() if s else None


def _clean_opt_int(val: Any, name: str) -> int | None:
    if val is None or val == "":
        return None
    try:
        return int(val)
    except (TypeError, ValueError) as exc:
        raise QueryValidationError(f"{name} must be an integer, got {val!r}") from exc


class SafeQueryService:
    """Executes privacy-guarded cohort count queries against the clean SQLite store."""

    def __init__(self, db_path: Path | str, *, k_threshold: int = K_ANONYMITY_THRESHOLD) -> None:
        self.db_path = Path(db_path)
        if not self.db_path.is_file():
            raise FileNotFoundError(f"Clean database not found: {self.db_path}")
        self.k_threshold = k_threshold

    def _connect_ro(self) -> sqlite3.Connection:
        uri = f"file:{self.db_path.resolve()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
        conn.row_factory = sqlite3.Row
        return conn

    def _build_count_sql(self, q: CohortQuery) -> tuple[str, list[Any]]:
        ctes: list[str] = []
        joins: list[str] = []
        wheres: list[str] = []
        params: list[Any] = []

        if q.gender is not None:
            wheres.append("p.gender = ?")
            params.append(q.gender)
        if q.race is not None:
            wheres.append("LOWER(p.race) = ?")
            params.append(q.race)
        if q.ethnicity is not None:
            wheres.append("LOWER(p.ethnicity) = ?")
            params.append(q.ethnicity)
        if q.state is not None:
            wheres.append("LOWER(p.state) = LOWER(?)")
            params.append(q.state)

        if q.condition_code is not None:
            joins.append(
                "INNER JOIN (SELECT DISTINCT patient_id FROM conditions WHERE code = ?) c "
                "ON c.patient_id = p.patient_id"
            )
            params.append(q.condition_code)

        has_drug = q.drug_generic is not None or q.drug_code is not None
        if has_drug:
            drug_preds: list[str] = []
            drug_params: list[Any] = []
            if q.drug_generic is not None:
                drug_preds.append("generic_name = ?")
                drug_params.append(q.drug_generic)
            if q.drug_code is not None:
                drug_preds.append("code = ?")
                drug_params.append(q.drug_code)
            ctes.append(
                f"first_drug AS ("
                f"  SELECT patient_id, MIN(start_date) AS first_start_date "
                f"  FROM medications WHERE {' AND '.join(drug_preds)} "
                f"  GROUP BY patient_id"
                f")"
            )
            # CTE params come first in SQLite execution order — collect separately
            cte_params = drug_params
            joins.append("INNER JOIN first_drug fd ON fd.patient_id = p.patient_id")

            age_sql = _AGE_EXPR.format(target="fd.first_start_date", birth="p.birth_date")
            if q.min_age_at_first_drug is not None:
                wheres.append(f"{age_sql} >= ?")
                params.append(q.min_age_at_first_drug)
            if q.max_age_at_first_drug is not None:
                wheres.append(f"{age_sql} <= ?")
                params.append(q.max_age_at_first_drug)
        else:
            cte_params = []

        if q.lab_code is not None:
            lab_preds = ["o.code = ?"]
            lab_params: list[Any] = [q.lab_code]
            if q.lab_unit is not None:
                lab_preds.append("o.unit = ?")
                lab_params.append(q.lab_unit)
            if q.lab_op is not None and q.lab_value is not None:
                op = ALLOWED_OPS[q.lab_op]
                lab_preds.append(f"o.value_numeric {op} ?")
                lab_params.append(q.lab_value)
            if q.lab_after_first_drug:
                lab_preds.append("o.obs_date > fd.first_start_date")
            wheres.append(
                f"EXISTS (SELECT 1 FROM observations o WHERE o.patient_id = p.patient_id "
                f"AND {' AND '.join(lab_preds)})"
            )
            params.extend(lab_params)

        cte_block = f"WITH {', '.join(ctes)} " if ctes else ""
        join_block = " ".join(joins)
        where_block = f"WHERE {' AND '.join(wheres)}" if wheres else ""
        sql = f"{cte_block}SELECT COUNT(DISTINCT p.patient_id) AS cnt FROM patients p {join_block} {where_block}"
        return sql, cte_params + params

    def _raw_count(self, q: CohortQuery) -> int:
        sql, params = self._build_count_sql(q)
        with self._connect_ro() as conn:
            row = conn.execute(sql, params).fetchone()
            return int(row[0]) if row else 0

    def _apply_suppression(self, count: int) -> dict[str, Any]:
        # Suppress EVERY count < k_threshold (including 0) to avoid 0-vs-1..9 side channel
        if count < self.k_threshold:
            return {
                "suppressed": True,
                "patient_count": None,
                "threshold": self.k_threshold,
                "reason": (
                    f"Count suppressed to protect patient privacy "
                    f"(minimum releasable cohort size is {self.k_threshold})."
                ),
            }
        return {
            "suppressed": False,
            "patient_count": count,
            "threshold": self.k_threshold,
        }

    def execute_query(self, q: CohortQuery) -> dict[str, Any]:
        """Run a privacy-guarded cohort count query (never exposes counts < k)."""
        cnt = self._raw_count(q)
        result = self._apply_suppression(cnt)
        result["filters"] = {
            k: v
            for k, v in {
                "condition_code": q.condition_code,
                "drug_generic": q.drug_generic,
                "drug_code": q.drug_code,
                "lab_code": q.lab_code,
                "lab_op": q.lab_op,
                "lab_value": q.lab_value,
                "lab_unit": q.lab_unit,
                "lab_after_first_drug": q.lab_after_first_drug or None,
                "min_age_at_first_drug": q.min_age_at_first_drug,
                "max_age_at_first_drug": q.max_age_at_first_drug,
                "gender": q.gender,
                "race": q.race,
                "ethnicity": q.ethnicity,
                "state": q.state,
            }.items()
            if v is not None
        }
        return result

    def answer_research_question(self) -> dict[str, Any]:
        """Answer the hackathon research question via the same safe query engine."""
        q = CohortQuery(
            condition_code=DIABETES_SNOMED_CODE,
            drug_generic=METFORMIN_KEYWORD,
            min_age_at_first_drug=MIN_ADULT_AGE,
            lab_code=HBA1C_LOINC_CODE,
            lab_op=">",
            lab_value=HBA1C_DEFAULT_THRESHOLD,
            lab_unit=HBA1C_EXPECTED_UNIT,
            lab_after_first_drug=True,
        )
        res = self.execute_query(q)
        res["question"] = (
            "How many patients aged 18 or over when they started metformin, with type 2 diabetes "
            "(SNOMED 44054006), had at least one HbA1c (LOINC 4548-4) above 5.7% on a later day "
            "than their first metformin start date?"
        )
        return res

    def research_question_raw_count_for_verification(self) -> int:
        """Internal helper strictly for verifying date-shift invariance in tests/audit."""
        q = CohortQuery(
            condition_code=DIABETES_SNOMED_CODE,
            drug_generic=METFORMIN_KEYWORD,
            min_age_at_first_drug=MIN_ADULT_AGE,
            lab_code=HBA1C_LOINC_CODE,
            lab_op=">",
            lab_value=HBA1C_DEFAULT_THRESHOLD,
            lab_unit=HBA1C_EXPECTED_UNIT,
            lab_after_first_drug=True,
        )
        return self._raw_count(q)

    def get_rule_impact(self) -> list[dict[str, Any]]:
        with self._connect_ro() as conn:
            rows = conn.execute(
                "SELECT rule_id, source_file, action, affected_rows, description "
                "FROM rule_impact ORDER BY source_file, rule_id"
            ).fetchall()
            return [dict(r) for r in rows]

    def get_quarantine_summary(self) -> list[dict[str, Any]]:
        with self._connect_ro() as conn:
            rows = conn.execute(
                "SELECT source_file, rule_id, action, COUNT(*) AS row_count, MIN(reason) AS sample_reason "
                "FROM quarantine GROUP BY source_file, rule_id, action "
                "ORDER BY source_file, rule_id"
            ).fetchall()
            return [dict(r) for r in rows]

    def get_metadata(self) -> dict[str, str]:
        with self._connect_ro() as conn:
            rows = conn.execute("SELECT key, value FROM pipeline_metadata ORDER BY key").fetchall()
            return {r["key"]: r["value"] for r in rows}


def make_http_handler(service: SafeQueryService):
    class ClinicalAPIHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Keep server output clean; never log request payloads

        def _send_json(self, status: int, body: dict[str, Any] | list[Any]) -> None:
            data = json.dumps(body, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path in ("/", "/api/v1/health"):
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "service": "Mini Clinical Data Platform Query API",
                        "k_anonymity_threshold": service.k_threshold,
                        "endpoints": [
                            "GET /api/v1/health",
                            "GET /api/v1/research-question",
                            "POST /api/v1/query",
                            "GET /api/v1/audit/rules",
                            "GET /api/v1/audit/quarantine-summary",
                            "GET /api/v1/audit/metadata",
                        ],
                    },
                )
                return
            if path == "/api/v1/research-question":
                self._send_json(HTTPStatus.OK, service.answer_research_question())
                return
            if path == "/api/v1/audit/rules":
                self._send_json(HTTPStatus.OK, {"rules": service.get_rule_impact()})
                return
            if path == "/api/v1/audit/quarantine-summary":
                self._send_json(HTTPStatus.OK, {"quarantine": service.get_quarantine_summary()})
                return
            if path == "/api/v1/audit/metadata":
                self._send_json(HTTPStatus.OK, {"metadata": service.get_metadata()})
                return
            if any(seg in path for seg in ("/patients", "/records", "/rows", "/raw", "/export")):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Individual patient records are never exposed by this API."},
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {path}"})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path.rstrip("/")
            if path != "/api/v1/query":
                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {path}"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 16_384:
                    raise QueryValidationError("Request body must be valid JSON (max 16 KB).")
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                if not isinstance(payload, dict):
                    raise QueryValidationError("JSON body must be an object.")
                q = CohortQuery.from_dict(payload)
                result = service.execute_query(q)
                status = HTTPStatus.FORBIDDEN if result["suppressed"] else HTTPStatus.OK
                self._send_json(status, result)
            except QueryValidationError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except json.JSONDecodeError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Malformed JSON payload."})

    return ClinicalAPIHandler


def serve_api(db_path: Path | str, *, host: str = "127.0.0.1", port: int = 8000, k_threshold: int = K_ANONYMITY_THRESHOLD) -> None:
    service = SafeQueryService(db_path, k_threshold=k_threshold)
    server = ThreadingHTTPServer((host, port), make_http_handler(service))
    print(f"Serving Mini Clinical Data Platform API at http://{host}:{port} (k >= {k_threshold})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down API server.")
    finally:
        server.server_close()
