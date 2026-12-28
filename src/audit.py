"""Module 6 (Original Bonus Feature): Automated Privacy Leak Scanner,
Date-Shift Invariance Verifier, and Differencing-Attack Simulator.

Why we built this:
  Most pipelines assert privacy on paper without proving it. Studying the < 10
  suppression rule reveals a classic attack vector (like prefix-sum inversion in
  competitive programming): two individually legal queries Q1 >= 10 and Q2 >= 10
  can subtract to isolate 1 patient (Q1 - Q2 = 1).

This module audits our own platform like an attacker:
  1. `scan_for_pii_leakage`: confirms zero original IDs, SSNs, names, addresses,
     UUIDs, or dropped PII columns appear anywhere in the DB or API responses.
  2. `verify_date_shift_invariance`: confirms consistent per-patient date shifting
     moves patient dates across all 4 tables while keeping the research question
     answer 100% unchanged.
  3. `simulate_differencing_attack`: queries ONLY the public SafeQueryService to
     demonstrate real pairs (Q1 >= 10, Q2 >= 10) where |Q1 - Q2| < 10 (ideally 1),
     quantifying why threshold suppression alone needs multi-query defenses.
"""

from __future__ import annotations

import csv
import json
import random
import re
import sqlite3
import tempfile
from pathlib import Path
from typing import Any

from src.config import (
    DEFAULT_DATE_SHIFT_MAX_DAYS,
    DIABETES_SNOMED_CODE,
    HBA1C_EXPECTED_UNIT,
    HBA1C_LOINC_CODE,
    K_ANONYMITY_THRESHOLD,
    METFORMIN_KEYWORD,
    MIN_ADULT_AGE,
    PATIENT_PII_DROP_COLUMNS,
    PipelineConfig,
)
from src.normalize import run_etl_pipeline
from src.privacy import resolve_hmac_key
from src.query_api import CellPartitionLedger, CohortQuery, SafeQueryService

UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")


def scan_for_pii_leakage(
    data_dir: Path,
    db_path: Path,
    *,
    k_threshold: int = K_ANONYMITY_THRESHOLD,
) -> dict[str, Any]:
    """Scan every table, column name, value, and sample API output for original PII."""
    # Gather raw identifying tokens from source CSVs (kept strictly in memory)
    sensitive_ids: set[str] = set()
    sensitive_names_addrs: set[str] = set()

    with (data_dir / "patients.csv").open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            for col in ("Id", "SSN", "DRIVERS", "PASSPORT"):
                val = row[col].strip()
                if val:
                    sensitive_ids.add(val)
            for col in ("FIRST", "LAST", "MAIDEN", "ADDRESS"):
                val = row[col].strip()
                # Ignore tiny generic words if any; Synthea names have numeric suffixes (e.g. Gregg522)
                if len(val) >= 5:
                    sensitive_names_addrs.add(val)

    conn = sqlite3.connect(f"file:{db_path.resolve()}?mode=ro", uri=True)
    tables = [
        r[0]
        for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    ]

    # 1. Column-name check
    dropped_lower = {c.lower() for c in PATIENT_PII_DROP_COLUMNS}
    forbidden_cols_found: list[str] = []
    for table in tables:
        cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]
        for col in cols:
            if col.lower() in dropped_lower:
                forbidden_cols_found.append(f"{table}.{col}")

    # 2. Value scan across ALL tables and columns
    id_leaks: list[str] = []
    name_addr_leaks: list[str] = []
    uuid_pattern_hits = 0
    ssn_pattern_hits = 0
    cells_scanned = 0

    for table in tables:
        cur = conn.execute(f"SELECT * FROM {table}")
        col_names = [desc[0] for desc in cur.description]
        for row in cur:
            for col_name, val in zip(col_names, row):
                if not isinstance(val, str) or not val:
                    continue
                cells_scanned += 1
                if val in sensitive_ids and len(id_leaks) < 10:
                    id_leaks.append(f"{table}.{col_name}")
                if val in sensitive_names_addrs and len(name_addr_leaks) < 10:
                    name_addr_leaks.append(f"{table}.{col_name}")
                if UUID_RE.search(val):
                    uuid_pattern_hits += 1
                if SSN_RE.search(val):
                    ssn_pattern_hits += 1
    conn.close()

    # 3. API response scan
    service = SafeQueryService(db_path, k_threshold=k_threshold)
    api_outputs = json.dumps(
        {
            "research_question": service.answer_research_question(),
            "rules": service.get_rule_impact(),
            "quarantine_summary": service.get_quarantine_summary(),
            "metadata": service.get_metadata(),
        }
    )
    api_uuid_hits = len(UUID_RE.findall(api_outputs))
    api_ssn_hits = len(SSN_RE.findall(api_outputs))
    api_id_hits = sum(1 for token in sensitive_ids if token in api_outputs)

    passed = (
        len(forbidden_cols_found) == 0
        and len(id_leaks) == 0
        and len(name_addr_leaks) == 0
        and uuid_pattern_hits == 0
        and ssn_pattern_hits == 0
        and api_uuid_hits == 0
        and api_ssn_hits == 0
        and api_id_hits == 0
    )

    return {
        "passed": passed,
        "tables_scanned": tables,
        "text_cells_scanned": cells_scanned,
        "forbidden_columns_present": forbidden_cols_found,
        "original_id_leaks": len(id_leaks),
        "original_name_or_address_leaks": len(name_addr_leaks),
        "uuid_pattern_hits_in_db": uuid_pattern_hits,
        "ssn_pattern_hits_in_db": ssn_pattern_hits,
        "api_uuid_hits": api_uuid_hits,
        "api_ssn_hits": api_ssn_hits,
        "api_original_id_hits": api_id_hits,
    }


def verify_date_shift_invariance(
    data_dir: Path,
    *,
    max_shift_days: int = DEFAULT_DATE_SHIFT_MAX_DAYS,
) -> dict[str, Any]:
    """Build unshifted and shifted DBs with the same key and prove exact invariance."""
    key_bytes, _ = resolve_hmac_key()
    with tempfile.TemporaryDirectory() as tmp:
        unshifted_db = Path(tmp) / "unshifted.db"
        shifted_db = Path(tmp) / "shifted.db"

        run_etl_pipeline(
            PipelineConfig(
                data_dir=str(data_dir),
                db_path=str(unshifted_db),
                enable_date_shift=False,
                date_shift_max_days=max_shift_days,
            ),
            hmac_key=key_bytes,
        )
        run_etl_pipeline(
            PipelineConfig(
                data_dir=str(data_dir),
                db_path=str(shifted_db),
                enable_date_shift=True,
                date_shift_max_days=max_shift_days,
            ),
            hmac_key=key_bytes,
        )

        svc_unshifted = SafeQueryService(unshifted_db)
        svc_shifted = SafeQueryService(shifted_db)

        cnt_unshifted = svc_unshifted.research_question_raw_count_for_verification()
        cnt_shifted = svc_shifted.research_question_raw_count_for_verification()

        # Verify patients' birth_dates ACTUALLY changed and cross-table deltas stayed constant
        c1 = sqlite3.connect(f"file:{unshifted_db}?mode=ro", uri=True)
        c2 = sqlite3.connect(f"file:{shifted_db}?mode=ro", uri=True)
        b1 = dict(c1.execute("SELECT patient_id, birth_date FROM patients").fetchall())
        b2 = dict(c2.execute("SELECT patient_id, birth_date FROM patients").fetchall())
        moved_count = sum(1 for pid, d in b1.items() if b2.get(pid) != d)

        # Check relative offset between patient birth_date and earliest observation date
        rel_sql = """
            SELECT p.patient_id, CAST(julianday(MIN(o.obs_date)) - julianday(p.birth_date) AS INTEGER)
            FROM patients p
            INNER JOIN observations o ON o.patient_id = p.patient_id
            GROUP BY p.patient_id
        """
        r1 = dict(c1.execute(rel_sql).fetchall())
        r2 = dict(c2.execute(rel_sql).fetchall())
        relative_mismatches = sum(1 for pid, delta in r1.items() if r2.get(pid) != delta)
        c1.close()
        c2.close()

    return {
        "passed": (
            cnt_unshifted == cnt_shifted
            and moved_count == len(b1)
            and relative_mismatches == 0
        ),
        "unshifted_research_count": cnt_unshifted,
        "shifted_research_count": cnt_shifted,
        "counts_identical": cnt_unshifted == cnt_shifted,
        "patients_total": len(b1),
        "patients_with_dates_moved": moved_count,
        "cross_table_relative_delta_mismatches": relative_mismatches,
    }


def simulate_differencing_attack(
    db_path: Path,
    *,
    k_threshold: int = K_ANONYMITY_THRESHOLD,
) -> dict[str, Any]:
    """Demonstrate multi-query differencing attacks strictly through the public Query API.

    Scans adjacent HbA1c cutoffs (e.g. `> X` vs `> X + 0.1`) on the adult diabetic
    metformin cohort where BOTH queries return >= k_threshold (legal under simple
    suppression!), yet `Q1 - Q2` exposes a small cell (< 10) or single patient (= 1).
    """
    service = SafeQueryService(db_path, k_threshold=k_threshold)

    results: list[tuple[float, dict[str, Any]]] = []
    # Scan thresholds 5.5 .. 9.0 in 0.1% steps strictly via public execute_query()
    for tenths in range(55, 91):
        thr = round(tenths / 10.0, 1)
        q = CohortQuery(
            condition_code=DIABETES_SNOMED_CODE,
            drug_generic=METFORMIN_KEYWORD,
            min_age_at_first_drug=MIN_ADULT_AGE,
            lab_code=HBA1C_LOINC_CODE,
            lab_op=">",
            lab_value=thr,
            lab_unit=HBA1C_EXPECTED_UNIT,
            lab_after_first_drug=True,
        )
        res = service.execute_query(q)
        results.append((thr, res))

    exact_single_patient_leaks: list[dict[str, Any]] = []
    small_cell_leaks: list[dict[str, Any]] = []
    for (t1, r1), (t2, r2) in zip(results, results[1:]):
        if r1["suppressed"] or r2["suppressed"]:
            continue
        diff = r1["patient_count"] - r2["patient_count"]
        if 1 <= diff < k_threshold:
            entry = {
                "query_a": f"adult diabetic metformin patients with HbA1c > {t1}%",
                "count_a": r1["patient_count"],
                "query_b": f"adult diabetic metformin patients with HbA1c > {t2}%",
                "count_b": r2["patient_count"],
                "inferred_bucket": f"{t1}% < max_post_metformin_HbA1c <= {t2}%",
                "inferred_count": diff,
            }
            small_cell_leaks.append(entry)
            if diff == 1:
                exact_single_patient_leaks.append(entry)

    return {
        "k_threshold": k_threshold,
        "attack_demonstrated": len(small_cell_leaks) > 0,
        "queries_issued": len(results),
        "single_patient_isolations_found": len(exact_single_patient_leaks),
        "small_cell_leaks_found": len(small_cell_leaks),
        "sample_single_patient_attack": exact_single_patient_leaks[:3],
        "sample_small_cell_attacks": small_cell_leaks[:5],
        "takeaway": (
            "Simple k-anonymity suppression (< 10) blocks direct small-cell queries, "
            "but adjacent legal queries (both >= 10) can be subtracted to reveal counts < 10 "
            "or even isolate 1 individual. Production defenses: differential privacy noise, "
            "rounded/bucketed counts, coarse pre-defined lab bins, and per-user query budgets."
        ),
    }


def measure_ledger_utility(
    db_path: Path,
    *,
    k_threshold: int = K_ANONYMITY_THRESHOLD,
    trials: int = 20,
    seed: int = 2026,
) -> dict[str, Any]:
    """Quantify the privacy-vs-utility tradeoff of `CellPartitionLedger`.

    Starts with the hackathon research question, then draws random sequences of
    the top 12 largest diagnosis/drug cohorts across `trials` shuffled runs and
    records the fraction of queries accepted at step 2, 3, 4, and 5.
    """
    conn = sqlite3.connect(f"file:{db_path.resolve()}?mode=ro", uri=True)
    pids = [r[0] for r in conn.execute("SELECT patient_id FROM patients ORDER BY patient_id")]
    bit_of = {pid: i for i, pid in enumerate(pids)}
    n = len(pids)

    # Seed query: exact research question bitmask
    rq_rows = conn.execute(
        """
        WITH first_met AS (
            SELECT patient_id, MIN(start_date) AS first_start
            FROM medications WHERE generic_name = ? GROUP BY patient_id
        )
        SELECT DISTINCT p.patient_id
        FROM patients p
        INNER JOIN (SELECT DISTINCT patient_id FROM conditions WHERE code = ?) c
            ON c.patient_id = p.patient_id
        INNER JOIN first_met fm ON fm.patient_id = p.patient_id
        WHERE (
            CAST(strftime('%Y', fm.first_start) AS INTEGER)
            - CAST(strftime('%Y', p.birth_date) AS INTEGER)
            - (strftime('%m-%d', fm.first_start) < strftime('%m-%d', p.birth_date))
        ) >= ?
          AND EXISTS (
              SELECT 1 FROM observations o
              WHERE o.patient_id = p.patient_id AND o.code = ? AND o.unit = ?
                AND o.value_numeric > ? AND o.obs_date > fm.first_start
          )
        """,
        (METFORMIN_KEYWORD, DIABETES_SNOMED_CODE, MIN_ADULT_AGE, HBA1C_LOINC_CODE, HBA1C_EXPECTED_UNIT, 5.7),
    ).fetchall()
    seed_mask = 0
    for (pid,) in rq_rows:
        seed_mask |= 1 << bit_of[pid]

    top_conds = [
        r[0] for r in conn.execute(
            "SELECT code FROM conditions GROUP BY code HAVING COUNT(DISTINCT patient_id) >= ? "
            "ORDER BY COUNT(DISTINCT patient_id) DESC LIMIT 6",
            (k_threshold,),
        )
    ]
    top_drugs = [
        r[0] for r in conn.execute(
            "SELECT generic_name FROM medications GROUP BY generic_name HAVING COUNT(DISTINCT patient_id) >= ? "
            "ORDER BY COUNT(DISTINCT patient_id) DESC LIMIT 6",
            (k_threshold,),
        )
    ]

    pool: list[int] = []
    for code in top_conds:
        m = 0
        for (pid,) in conn.execute("SELECT DISTINCT patient_id FROM conditions WHERE code = ?", (code,)):
            m |= 1 << bit_of[pid]
        pool.append(m)
    for drug in top_drugs:
        m = 0
        for (pid,) in conn.execute("SELECT DISTINCT patient_id FROM medications WHERE generic_name = ?", (drug,)):
            m |= 1 << bit_of[pid]
        pool.append(m)
    conn.close()

    if len(pool) < 4 or n == 0:
        return {"trials": 0, "pool_size": len(pool), "acceptance_pct_by_step": {}}

    rng = random.Random(seed)
    steps_to_track = (2, 3, 4, 5)
    accepted_counts = {s: 0 for s in steps_to_track}

    for _ in range(trials):
        ledger = CellPartitionLedger(n, k_threshold=k_threshold)
        ledger.check_and_commit(seed_mask)
        order = pool[:]
        rng.shuffle(order)
        for idx, step in enumerate(steps_to_track):
            if ledger.check_and_commit(order[idx]):
                accepted_counts[step] += 1

    return {
        "trials": trials,
        "pool_size": len(pool),
        "k_threshold": k_threshold,
        "acceptance_pct_by_step": {
            f"query_{s}": round((accepted_counts[s] / trials) * 100.0, 1)
            for s in steps_to_track
        },
        "note": (
            "Measures exact cell-partition ledger utility after the seed research question: "
            "zero-leakage exact answers stay high-safety, though overlapping follow-ups are "
            "refused more often as atoms shrink (motivates DP/epsilon-budgeting in production)."
        ),
    }
