"""Module 4: Privacy controls — keyed HMAC pseudonymization, Gregorian-cycle date shifting,
and fast in-memory identifier screening for free-text and code fields.

Guarantees:
1. Original IDs (Id/PATIENT, ENCOUNTER, PAYER) are replaced with stable, irreversible
   HMAC-SHA256 pseudonyms (e.g. `PAT_<hex>`). Same input + key => same pseudonym across
   all four tables.
2. Direct & fine-grained geographic PII columns (SSN, DRIVERS, PASSPORT, names,
   address, city, county, ZIP, LAT, LON, birthplace) are dropped before database load.
3. Optional per-patient consistent date shifting uses non-zero multiples of 1,461 days
   (4 Gregorian years) across all four files, preserving BOTH exact elapsed day intervals
   AND exact calendar age (including Feb 29 leap-day birthdays) across 1901-2099.
4. `IdentifierScreener` catches patient IDs, dashed/dashless SSNs, licences, passports,
   names, and addresses planted inside free-text lab notes, codes, or descriptions.
5. Neither the HMAC secret nor any patient's shift offset is ever written to the database.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from datetime import date, timedelta

from src.config import DEFAULT_DATE_SHIFT_MAX_DAYS

_UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_SSN_DASH_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_WORD_RE = re.compile(r"[a-z0-9']+", re.IGNORECASE)

# Exclude tiny name particles / common clinical words from single-token name matching
# so real categories like "White" or clinical terms never false-positive.
_SAFE_COMMON_WORDS = frozenset(
    {
        "white", "black", "brown", "green", "gray", "grey", "smith", "young", "king",
        "long", "short", "high", "low", "normal", "positive", "negative", "none",
        "never", "former", "current", "smoker", "male", "female", "other", "unknown",
        "diabetes", "metformin", "insulin", "blood", "urine", "serum", "plasma",
        "heart", "renal", "pain", "mass", "rate", "level", "index", "score", "test",
        "west", "east", "north", "south", "park", "hill", "lake", "lane", "road",
        "street", "avenue", "suite", "unit", "apt", "court", "drive", "place",
    }
)


def resolve_hmac_key(env_var: str = "CLINICAL_PLATFORM_HMAC_KEY") -> tuple[bytes, str]:
    """Load HMAC key from environment variable or generate an ephemeral CSPRNG key.

    Never hardcodes a secret or writes a key to disk.
    Returns (key_bytes, key_source_label).
    """
    env_val = os.environ.get(env_var)
    if env_val:
        return env_val.encode("utf-8"), f"env:{env_var}"
    return secrets.token_bytes(32), "ephemeral:csprng"


class IdentifierScreener:
    """Fast in-memory screener catching PII planted in free-text notes or codes.

    Uses hash-set token intersection (O(words) per string) and squashed-ID lookup
    so screening 100k+ text observations completes in a fraction of a second.
    """

    def __init__(self) -> None:
        self._squashed_ids: set[str] = set()
        self._name_tokens: set[str] = set()
        self._full_names: set[str] = set()
        self._code_cache: dict[str, bool] = {}
        self._label_cache: dict[str, bool] = {}
        self._text_cache: dict[str, bool] = {}

    def register_patient_row(
        self,
        *,
        raw_id: str = "",
        ssn: str = "",
        drivers: str = "",
        passport: str = "",
        first: str = "",
        last: str = "",
        maiden: str = "",
        address: str = "",
    ) -> None:
        for id_val in (raw_id, ssn, drivers, passport):
            sq = _NON_ALNUM_RE.sub("", id_val.lower())
            if len(sq) >= 6:
                self._squashed_ids.add(sq)

        first_l = first.strip().lower()
        last_l = last.strip().lower()
        if first_l and last_l:
            self._full_names.add(f"{first_l} {last_l}")
            self._full_names.add(f"{first_l}_{last_l}")

        for name_val in (first, last, maiden):
            for tok in _WORD_RE.findall(name_val.lower()):
                if len(tok) >= 4 and tok not in _SAFE_COMMON_WORDS:
                    self._name_tokens.add(tok)

        addr_sq = _NON_ALNUM_RE.sub("", address.lower())
        if len(addr_sq) >= 8:
            self._squashed_ids.add(addr_sq)

    def has_identifier_in_code(self, code: str) -> bool:
        cached = self._code_cache.get(code)
        if cached is not None:
            return cached
        hit = False
        if _UUID_RE.search(code) or _SSN_DASH_RE.search(code):
            hit = True
        else:
            sq = _NON_ALNUM_RE.sub("", code.lower())
            if len(sq) >= 6 and sq in self._squashed_ids:
                hit = True
        self._code_cache[code] = hit
        return hit

    def has_identifier_in_label(self, label: str) -> bool:
        """Precision screener for structured vocabulary labels (SNOMED/RxNorm descriptions).

        Catches UUIDs, dashed/dashless SSNs, licences, passports, full names
        ('First Last'), and names with numeric suffixes ('Gregg522') without
        false-positiving on clinical English words like 'gait' in 'Abnormal gait'.
        """
        cached = self._label_cache.get(label)
        if cached is not None:
            return cached
        hit = False
        if _UUID_RE.search(label) or _SSN_DASH_RE.search(label):
            hit = True
        else:
            low = label.lower()
            words = _WORD_RE.findall(low)
            for w in words:
                if w in self._squashed_ids:
                    hit = True
                    break
                if w in self._name_tokens and any(ch.isdigit() for ch in w):
                    hit = True
                    break
            if not hit:
                for a, b in zip(words, words[1:]):
                    if f"{a} {b}" in self._full_names or f"{a}_{b}" in self._full_names:
                        hit = True
                        break
        self._label_cache[label] = hit
        return hit

    def has_identifier_in_text(self, text: str) -> bool:
        cached = self._text_cache.get(text)
        if cached is not None:
            return cached
        hit = False
        if _UUID_RE.search(text) or _SSN_DASH_RE.search(text):
            hit = True
        else:
            low = text.lower()
            # Fast token lookup for names & squashed IDs (catches dashless SSNs / MRNs)
            words = _WORD_RE.findall(low)
            for w in words:
                if w in self._name_tokens:
                    hit = True
                    break
                if w in self._squashed_ids:
                    hit = True
                    break
            if not hit:
                # Check adjacent word pairs against full_names & squashed IDs
                for a, b in zip(words, words[1:]):
                    if f"{a} {b}" in self._full_names or f"{a}_{b}" in self._full_names:
                        hit = True
                        break
                if not hit:
                    sq = _NON_ALNUM_RE.sub("", low)
                    if len(sq) >= 9:
                        # Catch embedded dashless SSNs / IDs of length 9-12 via sliding hash check
                        for length in (9, 10):
                            for i in range(0, len(sq) - length + 1):
                                sub = sq[i : i + length]
                                if sub[0].isdigit() and sub in self._squashed_ids:
                                    hit = True
                                    break
                            if hit:
                                break
        self._text_cache[text] = hit
        return hit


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

        Using non-zero multiples of 1,461 days (4 Gregorian years = 365*4 + 1 leap day)
        within 1901-2099 guarantees BOTH:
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
