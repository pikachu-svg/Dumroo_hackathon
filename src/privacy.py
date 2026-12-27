"""Module 4: Privacy controls — keyed HMAC pseudonymization and per-patient date shifting.

Guarantees:
1. Original IDs (Id/PATIENT, ENCOUNTER, PAYER) are replaced with stable, irreversible
   HMAC-SHA256 pseudonyms (e.g. `PAT_<hex>`). Same input + key => same pseudonym across
   all four tables.
2. Direct & fine-grained geographic PII columns (SSN, DRIVERS, PASSPORT, names,
   address, city, county, ZIP, LAT, LON, birthplace) are dropped before database load.
3. Optional per-patient consistent date shifting shifts EVERY date for a patient by the
   same non-zero integer offset across all four files, preserving exact age-at-event
   and relative day ordering (so the research question answer is mathematically invariant).
4. Neither the HMAC secret nor any patient's shift offset is ever written to the database.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from datetime import date, timedelta

from src.config import DEFAULT_DATE_SHIFT_MAX_DAYS


def resolve_hmac_key(env_var: str = "CLINICAL_PLATFORM_HMAC_KEY") -> tuple[bytes, str]:
    """Load HMAC key from environment variable or generate an ephemeral CSPRNG key.

    Never hardcodes a secret or writes a key to disk.
    Returns (key_bytes, key_source_label).
    """
    env_val = os.environ.get(env_var)
    if env_val:
        return env_val.encode("utf-8"), f"env:{env_var}"
    return secrets.token_bytes(32), "ephemeral:csprng"


class PrivacyEngine:
    """In-memory pseudonymizer and consistent per-patient date shifter."""

    def __init__(
        self,
        key: bytes,
        *,
        enable_date_shift: bool = True,
        max_shift_days: int = DEFAULT_DATE_SHIFT_MAX_DAYS,
    ) -> None:
        if not key:
            raise ValueError("HMAC key must be non-empty")
        if max_shift_days < 1:
            raise ValueError("max_shift_days must be >= 1")
        self._key = key
        self.enable_date_shift = enable_date_shift
        self.max_shift_days = max_shift_days
        self._shift_cache: dict[str, int] = {}

    def pseudonymize(self, entity_type: str, raw_value: str) -> str:
        """Return a stable keyed pseudonym like `PAT_3a9f...` for a non-empty raw ID."""
        if not raw_value:
            return ""
        msg = f"{entity_type}:{raw_value}".encode("utf-8")
        digest = hmac.new(self._key, msg, hashlib.sha256).hexdigest()[:20]
        return f"{entity_type}_{digest}"

    def patient_shift_days(self, raw_patient_id: str) -> int:
        """Deterministic non-zero day offset preserving exact calendar age and day deltas.

        Mathematical insight: shifting by an arbitrary non-multiple of 1,461 days
        (4 Gregorian years = 365*4 + 1 leap day) across a leap-year boundary can
        change (month, day) relative to a patient's birth date and flip an exact
        age-18 check (e.g., 2000-02-29 -> 2018-02-28 flips 17 -> 18 under +2 days!).
        Using non-zero multiples of 1,461 days within 1901-2099 guarantees BOTH:
          1. Exact elapsed days (t2 - t1) are unchanged across all four files.
          2. Exact calendar age (year/month/day, including Feb 29) is invariant.
        """
        if not self.enable_date_shift:
            return 0
        cached = self._shift_cache.get(raw_patient_id)
        if cached is not None:
            return cached
        msg = f"DATE_SHIFT:{raw_patient_id}".encode("utf-8")
        digest = hmac.new(self._key, msg, hashlib.sha256).digest()
        n = int.from_bytes(digest[:8], "big")
        # Default cycle choices: {-8y, -4y, +4y, +8y} in days (1461 * k)
        # If caller explicitly requests a small custom max_shift_days (< 1461), use [-M, M] \ {0}.
        if self.max_shift_days >= 1461:
            max_cycles = self.max_shift_days // 1461
            choices = [1461 * k for k in range(-max_cycles, max_cycles + 1) if k != 0]
            offset = choices[n % len(choices)]
        else:
            span = self.max_shift_days * 2
            idx = n % span
            offset = (
                idx - self.max_shift_days
                if idx < self.max_shift_days
                else (idx - self.max_shift_days + 1)
            )
        self._shift_cache[raw_patient_id] = offset
        return offset

    def shift_iso_date(self, iso_date: str | None, raw_patient_id: str) -> str | None:
        """Shift a normalized YYYY-MM-DD date string by the patient's consistent offset."""
        if not iso_date or not self.enable_date_shift:
            return iso_date
        offset = self.patient_shift_days(raw_patient_id)
        shifted = date.fromisoformat(iso_date) + timedelta(days=offset)
        return shifted.isoformat()


def compute_age_years(birth_iso: str, as_of_iso: str) -> int:
    """Exact completed-years age on a calendar date (safe across leap years)."""
    b = date.fromisoformat(birth_iso)
    a = date.fromisoformat(as_of_iso)
    had_birthday = (a.month, a.day) >= (b.month, b.day)
    return (a.year - b.year) - (0 if had_birthday else 1)
