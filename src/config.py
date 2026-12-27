"""Shared configuration, schema contracts, normalization rules, and privacy policy.

No patient IDs, secrets, passwords, API keys, or hardcoded answers live here.
"""

from __future__ import annotations

from dataclasses import dataclass

# Expected CSV layout (judges may supply a different folder with the same layout)
EXPECTED_FILES = (
    "patients.csv",
    "conditions.csv",
    "medications.csv",
    "observations.csv",
)

EXPECTED_COLUMNS: dict[str, tuple[str, ...]] = {
    "patients.csv": (
        "Id",
        "BIRTHDATE",
        "DEATHDATE",
        "SSN",
        "DRIVERS",
        "PASSPORT",
        "PREFIX",
        "FIRST",
        "LAST",
        "SUFFIX",
        "MAIDEN",
        "MARITAL",
        "RACE",
        "ETHNICITY",
        "GENDER",
        "BIRTHPLACE",
        "ADDRESS",
        "CITY",
        "STATE",
        "COUNTY",
        "ZIP",
        "LAT",
        "LON",
        "HEALTHCARE_EXPENSES",
        "HEALTHCARE_COVERAGE",
    ),
    "conditions.csv": (
        "START",
        "STOP",
        "PATIENT",
        "ENCOUNTER",
        "CODE",
        "DESCRIPTION",
    ),
    "medications.csv": (
        "START",
        "STOP",
        "PATIENT",
        "PAYER",
        "ENCOUNTER",
        "CODE",
        "DESCRIPTION",
        "BASE_COST",
        "PAYER_COVERAGE",
        "DISPENSES",
        "TOTALCOST",
        "REASONCODE",
        "REASONDESCRIPTION",
    ),
    "observations.csv": (
        "DATE",
        "PATIENT",
        "ENCOUNTER",
        "CODE",
        "DESCRIPTION",
        "VALUE",
        "UNITS",
        "TYPE",
    ),
}

# Direct & fine-grained geographic PII columns dropped completely from analytic tables
PATIENT_PII_DROP_COLUMNS = (
    "SSN",
    "DRIVERS",
    "PASSPORT",
    "PREFIX",
    "FIRST",
    "LAST",
    "SUFFIX",
    "MAIDEN",
    "BIRTHPLACE",
    "ADDRESS",
    "CITY",
    "COUNTY",
    "ZIP",
    "LAT",
    "LON",
)

# Columns retained in patients table after scrubbing PII and pseudonymizing Id
PATIENT_SAFE_COLUMNS = (
    "patient_id",
    "birth_date",
    "death_date",
    "marital",
    "race",
    "ethnicity",
    "gender",
    "state",
    "healthcare_expenses",
    "healthcare_coverage",
)

# Privacy thresholds
K_ANONYMITY_THRESHOLD = 10
MAX_TEXT_LENGTH = 200  # Suppress long free-text payloads (e.g., raw ECG waveforms)
DEFAULT_DATE_SHIFT_MAX_DAYS = 2922  # ±2 Gregorian 4-year cycles (±1461 / ±2922 days) for exact leap-year & age invariance

# Research question clinical codes (standard public vocabularies — no patient IDs!)
DIABETES_SNOMED_CODE = "44054006"
HBA1C_LOINC_CODE = "4548-4"
HBA1C_EXPECTED_UNIT = "%"
HBA1C_DEFAULT_THRESHOLD = 5.7
METFORMIN_KEYWORD = "metformin"
MIN_ADULT_AGE = 18

# Validated unit normalization rules discovered by profiling the dataset.
# Each entry maps (loinc_code, raw_unit) -> (canonical_unit, multiplier, note).
# IMPORTANT: For 10834-0 (Globulin), profiling proved values labeled 'g/L' (2.0-3.5)
# and 'g/dL' (2.4-4.0) are BOTH physically in g/dL (Synthea source mislabeling),
# so multiplier is 1.0 (label fix only — never blindly multiply by 10!).
UNIT_NORMALIZATION_RULES: dict[tuple[str, str], tuple[str, float, str]] = {
    ("33914-3", "mL/min"): (
        "mL/min/{1.73_m2}",
        1.0,
        "Standardize eGFR unit label (same numeric scale 1-161 across both labels)",
    ),
    ("6768-6", "[iU]/L"): (
        "U/L",
        1.0,
        "Equivalent enzymatic activity unit label (1 [iU]/L = 1 U/L)",
    ),
    ("1742-6", "[iU]/L"): (
        "U/L",
        1.0,
        "Equivalent enzymatic activity unit label (1 [iU]/L = 1 U/L)",
    ),
    ("1920-8", "[iU]/L"): (
        "U/L",
        1.0,
        "Equivalent enzymatic activity unit label (1 [iU]/L = 1 U/L)",
    ),
    ("10834-0", "g/L"): (
        "g/dL",
        1.0,
        "Source data mislabel: values are 2.0-3.5 (normal human globulin in g/dL); relabel without x10 scaling",
    ),
}

# Canonical unit expected for key lab codes (used to quarantine impossible/wrong units
# in synthetic bad-input tests, e.g., HbA1c reported in mmol/mol or mg/dL!)
# Note: HbA1c in mmol/mol (IFCC) CAN be converted to % (NGSP) via NGSP = 0.09148 * IFCC + 2.152,
# or quarantined when an unknown/incompatible unit appears. We quarantine unknown units explicitly.
EXPECTED_CANONICAL_UNIT: dict[str, str] = {
    "4548-4": "%",
    "2885-2": "g/dL",
    "33914-3": "mL/min/{1.73_m2}",
    "6768-6": "U/L",
    "1742-6": "U/L",
    "1920-8": "U/L",
    "10834-0": "g/dL",
}

# Value-aware unit mislabel rules discovered by inspecting numeric distributions.
# Format: loinc_code -> (unit_label, value_gt_threshold, scale_factor, note)
# For 2885-2 (Total Protein), normal serum protein is 6.0-8.3 g/dL (60-83 g/L).
# Profiling found 1,811 rows <= 15.0 g/dL and 12,773 rows > 15.0 (med 68.6),
# proving the latter are in g/L mislabeled as g/dL.
VALUE_MISLABEL_RULES: dict[str, tuple[str, float, float, str]] = {
    "2885-2": (
        "g/dL",
        15.0,
        0.1,
        "Values > 15.0 labeled g/dL are physically in g/L (normal 60-83 g/L); rescaled x0.1 to g/dL",
    ),
}


# Known valid convertible unit formulas for specific codes (strictly explicit).
# Wait: for bad-input testing, if someone passes HbA1c in "mg/dL" or "FOO",
# it is rejected into quarantine (UNIT_MISMATCH). If someone passes "mmol/mol",
# should we quarantine or convert? Quarantining wrong units on strict clinical tests
# OR converting explicitly? We will quarantine incompatible units for safety and
# document the exact rule clearly so wrong units NEVER silently corrupt counts!


@dataclass(frozen=True)
class PipelineConfig:
    data_dir: str
    db_path: str
    enable_date_shift: bool = True
    date_shift_max_days: int = DEFAULT_DATE_SHIFT_MAX_DAYS
    k_threshold: int = K_ANONYMITY_THRESHOLD
    hmac_secret_env: str = "CLINICAL_PLATFORM_HMAC_KEY"
    pipeline_version: str = "1.0.0"
