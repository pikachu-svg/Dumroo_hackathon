"""Module 2: Database schema, CSV validation, and quarantine ledger helpers.

Never silently drops a row: every rejected, deduplicated, or flagged row is
recorded in the `quarantine` table with its source file, 1-based CSV row number,
rule ID, action, and sanitized reason (zero PII stored in quarantine).
"""

from __future__ import annotations

import csv
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Iterator

from src.config import EXPECTED_COLUMNS, EXPECTED_FILES


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS patients (
    patient_id TEXT PRIMARY KEY,
    birth_date TEXT NOT NULL,
    death_date TEXT,
    marital TEXT,
    race TEXT,
    ethnicity TEXT,
    gender TEXT,
    state TEXT,
    healthcare_expenses REAL,
    healthcare_coverage REAL
);

CREATE TABLE IF NOT EXISTS conditions (
    condition_row_id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id TEXT NOT NULL,
    encounter_id TEXT,
    start_date TEXT NOT NULL,
    stop_date TEXT,
    is_ongoing INTEGER NOT NULL,
    code TEXT NOT NULL,
    description TEXT NOT NULL,
    after_death_flag INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (patient_id) REFERENCES patients(patient_id)
);

CREATE TABLE IF NOT EXISTS medications (
    medication_row_id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id TEXT NOT NULL,
    payer_id TEXT,
    encounter_id TEXT,
    start_date TEXT NOT NULL,
    stop_date TEXT,
    is_ongoing INTEGER NOT NULL,
    code TEXT NOT NULL,
    generic_name TEXT NOT NULL,
    source_description TEXT NOT NULL,
    base_cost REAL,
    payer_coverage REAL,
    dispenses INTEGER,
    total_cost REAL,
    reason_code TEXT,
    reason_description TEXT,
    stop_before_start_flag INTEGER NOT NULL DEFAULT 0,
    after_death_flag INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (patient_id) REFERENCES patients(patient_id)
);

CREATE TABLE IF NOT EXISTS observations (
    observation_row_id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id TEXT NOT NULL,
    encounter_id TEXT,
    obs_date TEXT NOT NULL,
    code TEXT NOT NULL,
    description TEXT NOT NULL,
    value_text TEXT,
    value_numeric REAL,
    unit TEXT,
    original_unit TEXT,
    unit_normalized_flag INTEGER NOT NULL DEFAULT 0,
    obs_type TEXT,
    after_death_flag INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (patient_id) REFERENCES patients(patient_id)
);

CREATE TABLE IF NOT EXISTS quarantine (
    quarantine_id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_file TEXT NOT NULL,
    row_number INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    action TEXT NOT NULL,
    reason TEXT NOT NULL,
    detail TEXT
);

CREATE TABLE IF NOT EXISTS rule_impact (
    rule_id TEXT PRIMARY KEY,
    source_file TEXT NOT NULL,
    action TEXT NOT NULL,
    affected_rows INTEGER NOT NULL,
    description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pipeline_metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_conditions_patient ON conditions(patient_id);
CREATE INDEX IF NOT EXISTS idx_conditions_code ON conditions(code);
CREATE INDEX IF NOT EXISTS idx_medications_patient ON medications(patient_id);
CREATE INDEX IF NOT EXISTS idx_medications_generic ON medications(generic_name);
CREATE INDEX IF NOT EXISTS idx_medications_code ON medications(code);
CREATE INDEX IF NOT EXISTS idx_observations_patient ON observations(patient_id);
CREATE INDEX IF NOT EXISTS idx_observations_code ON observations(code);
CREATE INDEX IF NOT EXISTS idx_observations_code_val ON observations(code, value_numeric);
CREATE INDEX IF NOT EXISTS idx_quarantine_rule ON quarantine(rule_id);
CREATE INDEX IF NOT EXISTS idx_quarantine_file ON quarantine(source_file);
"""


def validate_data_dir(data_dir: Path) -> None:
    """Ensure all four expected CSV files exist with required columns."""
    if not data_dir.is_dir():
        raise FileNotFoundError(f"Data directory does not exist: {data_dir}")

    missing = [name for name in EXPECTED_FILES if not (data_dir / name).is_file()]
    if missing:
        raise FileNotFoundError(f"Missing required CSV files in {data_dir}: {missing}")

    for filename in EXPECTED_FILES:
        path = data_dir / filename
        with path.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.reader(fh)
            try:
                header = next(reader)
            except StopIteration as exc:
                raise ValueError(f"CSV file is empty: {path}") from exc
        missing_cols = [c for c in EXPECTED_COLUMNS[filename] if c not in header]
        if missing_cols:
            raise ValueError(
                f"{filename} is missing required columns: {missing_cols}"
            )


def init_database(db_path: Path) -> sqlite3.Connection:
    """Create a fresh clean SQLite database (removing any prior file at db_path)."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    wal = db_path.with_suffix(db_path.suffix + ".wal")
    if wal.exists():
        wal.unlink()
    shm = db_path.with_suffix(db_path.suffix + ".shm")
    if shm.exists():
        shm.unlink()

    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA foreign_keys = OFF;")  # Checked explicitly so orphans hit quarantine
    conn.execute("PRAGMA journal_mode = MEMORY;")
    conn.execute("PRAGMA synchronous = OFF;")
    conn.execute("PRAGMA temp_store = MEMORY;")
    conn.executescript(SCHEMA_SQL)
    return conn


def create_indexes(conn: sqlite3.Connection) -> None:
    conn.executescript(INDEX_SQL)
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.commit()


def iter_csv_rows(
    path: Path,
    expected_columns: tuple[str, ...],
) -> Iterator[tuple[int, list[str] | None, dict[str, int], str | None]]:
    """Yield (csv_row_number, row_values, col_index, error_reason).

    csv_row_number starts at 2 (line 1 is the header). Malformed rows with the
    wrong number of columns yield row_values=None and an error_reason so the
    caller can quarantine them instead of crashing or dropping silently.
    """
    with path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.reader(fh)
        header = next(reader)
        col_idx = {name: i for i, name in enumerate(header)}
        expected_len = len(header)
        for col in expected_columns:
            if col not in col_idx:
                raise ValueError(f"{path.name} missing column {col}")
        for row_num, row in enumerate(reader, start=2):
            if not row or (len(row) == 1 and row[0].strip() == ""):
                yield row_num, None, col_idx, "Blank CSV line"
                continue
            if len(row) != expected_len:
                yield (
                    row_num,
                    None,
                    col_idx,
                    f"Malformed row width: expected {expected_len} columns, got {len(row)}",
                )
                continue
            yield row_num, row, col_idx, None


class AuditTracker:
    """Buffers quarantine entries and aggregates rule impact counts."""

    def __init__(self, conn: sqlite3.Connection, batch_size: int = 5000) -> None:
        self.conn = conn
        self.batch_size = batch_size
        self._buffer: list[tuple[str, int, str, str, str, str | None]] = []
        self.rule_counts: Counter[tuple[str, str, str]] = Counter()
        self.rule_descriptions: dict[str, str] = {}

    def record(
        self,
        *,
        source_file: str,
        row_number: int,
        rule_id: str,
        action: str,
        reason: str,
        detail: str | None = None,
        rule_description: str | None = None,
    ) -> None:
        """Record a rejected, removed, or flagged row without storing PII."""
        self.rule_counts[(rule_id, source_file, action)] += 1
        if rule_id not in self.rule_descriptions:
            self.rule_descriptions[rule_id] = rule_description or reason
        self._buffer.append((source_file, row_number, rule_id, action, reason, detail))
        if len(self._buffer) >= self.batch_size:
            self.flush()

    def count_only(
        self,
        *,
        source_file: str,
        rule_id: str,
        action: str,
        description: str,
        amount: int = 1,
    ) -> None:
        """Count a normalization transform applied to valid retained rows."""
        self.rule_counts[(rule_id, source_file, action)] += amount
        if rule_id not in self.rule_descriptions:
            self.rule_descriptions[rule_id] = description

    def flush(self) -> None:
        if not self._buffer:
            return
        self.conn.executemany(
            """
            INSERT INTO quarantine (source_file, row_number, rule_id, action, reason, detail)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            self._buffer,
        )
        self._buffer.clear()

    def write_rule_impact(self) -> None:
        self.flush()
        rows = [
            (
                rule_id,
                source_file,
                action,
                count,
                self.rule_descriptions[rule_id],
            )
            for (rule_id, source_file, action), count in sorted(self.rule_counts.items())
        ]
        # Note: if a single rule_id applies to multiple files, make key unique via rule_id
        # (we use file-prefixed rule_ids across the pipeline).
        self.conn.executemany(
            """
            INSERT OR REPLACE INTO rule_impact
                (rule_id, source_file, action, affected_rows, description)
            VALUES (?, ?, ?, ?, ?)
            """,
            rows,
        )
        self.conn.commit()
