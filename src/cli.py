"""Module 7: One-command CLI runner for the Mini Clinical Data Platform.

Example:
  python3 -m src.cli run --data-dir coherent-clinical-data-csv --db-path artifacts/platform.db
  python3 -m src.cli serve --db-path artifacts/platform.db --port 8000
  python3 -m src.cli audit --data-dir coherent-clinical-data-csv --db-path artifacts/platform.db
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from src.audit import (
    measure_ledger_utility,
    scan_for_pii_leakage,
    simulate_differencing_attack,
    verify_date_shift_invariance,
)
from src.config import DEFAULT_DATE_SHIFT_MAX_DAYS, K_ANONYMITY_THRESHOLD, PipelineConfig
from src.normalize import run_etl_pipeline
from src.query_api import SafeQueryService, serve_api
from src.verify import verify_against_raw_csvs


def cmd_run(args: argparse.Namespace) -> int:
    cfg = PipelineConfig(
        data_dir=str(args.data_dir),
        db_path=str(args.db_path),
        enable_date_shift=not args.no_date_shift,
        date_shift_max_days=args.date_shift_max_days,
        k_threshold=args.k_threshold,
    )
    audit_csv = Path(args.db_path).parent / "audit_log.csv"
    print(f"[1/4] Building clean zero-PII database from: {cfg.data_dir}")
    summary = run_etl_pipeline(cfg, audit_csv_path=audit_csv)

    service = SafeQueryService(cfg.db_path, k_threshold=cfg.k_threshold, enforce_ledger=False)
    rq = service.answer_research_question()

    print("[2/4] Research Question Result:")
    print(f"      {rq['question']}")
    if rq["suppressed"]:
        print(f"      -> SUPPRESSED ({rq['reason']})")
    else:
        print(f"      -> {rq['patient_count']} patients")

    print("[3/4] Ingestion & Rule Impact Summary:")
    for fname, st in summary["files"].items():
        print(
            f"      {fname:<18} total={st['total_rows']:>9,}  loaded={st['loaded']:>9,}  "
            f"dupes={st['duplicates_removed']:>5,}  rejected={st['rejected']:>4,}"
        )
    print(f"      quarantine table total rows (rejected + duplicates + flagged): {summary['quarantine_rows']:,}")
    print(f"      human-readable audit CSV written to: {audit_csv}")

    audit_report: dict[str, object] = {}
    if not args.skip_audit:
        print("[4/4] Running Privacy Leak Scanner + Differencing-Attack Simulator...")
        leak = scan_for_pii_leakage(Path(cfg.data_dir), Path(cfg.db_path), k_threshold=cfg.k_threshold)
        diff = simulate_differencing_attack(Path(cfg.db_path), k_threshold=cfg.k_threshold)
        audit_report = {"pii_leak_scan": leak, "differencing_attack_simulation": diff}
        print(
            f"      PII leak scan: {'PASS' if leak['passed'] else 'FAIL'} "
            f"(cells scanned={leak['text_cells_scanned']:,}, "
            f"id_leaks={leak['original_id_leaks']}, uuid_hits={leak['uuid_pattern_hits_in_db']}, "
            f"ssn_hits={leak['ssn_pattern_hits_in_db']})"
        )
        print(
            f"      Differencing simulator: found {diff['small_cell_leaks_found']} small-cell pairs "
            f"({diff['single_patient_isolations_found']} isolating exactly 1 patient)"
        )
        if not leak["passed"]:
            Path(cfg.db_path).unlink(missing_ok=True)
            print("ERROR: PII leak scan failed! Output database removed.", file=sys.stderr)
            return 1

    if args.report_out:
        out_path = Path(args.report_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "pipeline_summary": summary,
            "research_question": rq,
            "audit": audit_report,
        }
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote run report to {out_path}")

    print(f"Done. Clean store written to {cfg.db_path}")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir)
    db_path = Path(args.db_path)

    leak = scan_for_pii_leakage(data_dir, db_path, k_threshold=args.k_threshold)
    invariance = verify_date_shift_invariance(data_dir)
    diff = simulate_differencing_attack(db_path, k_threshold=args.k_threshold)
    utility = measure_ledger_utility(db_path, k_threshold=args.k_threshold)

    report = {
        "pii_leak_scan": leak,
        "date_shift_invariance": invariance,
        "differencing_attack_simulation": diff,
        "ledger_utility_benchmark": utility,
    }
    print(json.dumps(report, indent=2))
    return 0 if (leak["passed"] and invariance["passed"]) else 1


def cmd_verify(args: argparse.Namespace) -> int:
    result = verify_against_raw_csvs(Path(args.data_dir), Path(args.db_path))
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


def cmd_serve(args: argparse.Namespace) -> int:
    ledger_path = None if args.no_ledger else (Path(args.db_path).parent / "query_ledger.json")
    serve_api(
        args.db_path,
        host=args.host,
        port=args.port,
        k_threshold=args.k_threshold,
        enforce_ledger=not args.no_ledger,
        ledger_path=ledger_path,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="clinical-platform",
        description="Mini Clinical Data Platform — Dumroo Hackathon 2026 (Problem 3)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Run full ETL, privacy scrubbing, research query, and audit.")
    p_run.add_argument("--data-dir", required=True, type=Path, help="Folder containing the 4 clinical CSVs.")
    p_run.add_argument("--db-path", default=Path("artifacts/platform.db"), type=Path)
    p_run.add_argument("--report-out", default=Path("artifacts/run_report.json"), type=Path)
    p_run.add_argument("--no-date-shift", action="store_true", help="Disable per-patient date shifting.")
    p_run.add_argument("--date-shift-max-days", type=int, default=DEFAULT_DATE_SHIFT_MAX_DAYS)
    p_run.add_argument("--k-threshold", type=int, default=K_ANONYMITY_THRESHOLD)
    p_run.add_argument("--skip-audit", action="store_true")
    p_run.set_defaults(func=cmd_run)

    p_audit = sub.add_parser("audit", help="Run PII leak scan, date-shift invariance check, and differencing sim.")
    p_audit.add_argument("--data-dir", required=True, type=Path)
    p_audit.add_argument("--db-path", default=Path("artifacts/platform.db"), type=Path)
    p_audit.add_argument("--k-threshold", type=int, default=K_ANONYMITY_THRESHOLD)
    p_audit.set_defaults(func=cmd_audit)

    p_verify = sub.add_parser("verify", help="Independent pure-CSV double-programming verification.")
    p_verify.add_argument("--data-dir", required=True, type=Path)
    p_verify.add_argument("--db-path", default=Path("artifacts/platform.db"), type=Path)
    p_verify.set_defaults(func=cmd_verify)

    p_serve = sub.add_parser("serve", help="Start the read-only privacy-guarded HTTP Query API.")
    p_serve.add_argument("--db-path", default=Path("artifacts/platform.db"), type=Path)
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)
    p_serve.add_argument("--k-threshold", type=int, default=K_ANONYMITY_THRESHOLD)
    p_serve.add_argument("--no-ledger", action="store_true", help="Disable CellPartitionLedger (demo only).")
    p_serve.set_defaults(func=cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
