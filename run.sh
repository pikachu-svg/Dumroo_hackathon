#!/usr/bin/env bash
set -euo pipefail

# One-command runner for the Mini Clinical Data Platform (zero external installs).
# Usage:
#   ./run.sh /path/to/coherent-clinical-data-csv
#   ./run.sh                                      # defaults to ./coherent-clinical-data-csv

DATA_DIR="${1:-coherent-clinical-data-csv}"
DB_PATH="${DB_PATH:-artifacts/platform.db}"
REPORT_PATH="${REPORT_PATH:-artifacts/run_report.json}"

if [[ ! -d "$DATA_DIR" ]]; then
  echo "ERROR: Data directory not found: $DATA_DIR" >&2
  echo "Usage: ./run.sh <path-to-coherent-clinical-data-csv>" >&2
  exit 1
fi

echo "=== [1/4] Pipeline Build, Research Question & Privacy Leak Scan ==="
python3 -m src.cli run --data-dir "$DATA_DIR" --db-path "$DB_PATH" --report-out "$REPORT_PATH"

echo ""
echo "=== [2/4] Independent Double-Programming Verification ==="
python3 -m src.cli verify --data-dir "$DATA_DIR" --db-path "$DB_PATH"

echo ""
echo "=== [3/4] Automated Test Suite (17 tests) ==="
python3 -m unittest discover -s tests -v

echo ""
echo "=== [4/4] Done ==="
echo "Clean store : $DB_PATH"
echo "Audit log   : $(dirname "$DB_PATH")/audit_log.csv"
echo "Run report  : $REPORT_PATH"
echo "Start API   : python3 -m src.cli serve --db-path $DB_PATH --port 8000"
echo "Red-team    : python3 -m demo.red_team --data-dir $DATA_DIR"
