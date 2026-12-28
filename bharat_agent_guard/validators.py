"""Deterministic validators for Indian regulatory, tax, banking, and DPI identifiers."""

from __future__ import annotations

import re
from dataclasses import dataclass

# Verhoeff tables used by UIDAI for 12-digit Aadhaar checksum verification.
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)

_PAN_ENTITY_TYPES: dict[str, str] = {
    "A": "Association of Persons (AOP)",
    "B": "Body of Individuals (BOI)",
    "C": "Company",
    "F": "Firm / LLP",
    "G": "Government",
    "H": "Hindu Undivided Family (HUF)",
    "J": "Artificial Juridical Person",
    "L": "Local Authority",
    "P": "Individual",
    "T": "Trust",
}

_GST_STATES: dict[str, str] = {
    "01": "Jammu & Kashmir",
    "02": "Himachal Pradesh",
    "03": "Punjab",
    "04": "Chandigarh",
    "05": "Uttarakhand",
    "06": "Haryana",
    "07": "Delhi",
    "08": "Rajasthan",
    "09": "Uttar Pradesh",
    "10": "Bihar",
    "11": "Sikkim",
    "12": "Arunachal Pradesh",
    "13": "Nagaland",
    "14": "Manipur",
    "15": "Mizoram",
    "16": "Tripura",
    "17": "Meghalaya",
    "18": "Assam",
    "19": "West Bengal",
    "20": "Jharkhand",
    "21": "Odisha",
    "22": "Chhattisgarh",
    "23": "Madhya Pradesh",
    "24": "Gujarat",
    "26": "Dadra & Nagar Haveli and Daman & Diu",
    "27": "Maharashtra",
    "29": "Karnataka",
    "30": "Goa",
    "31": "Lakshadweep",
    "32": "Kerala",
    "33": "Tamil Nadu",
    "34": "Puducherry",
    "35": "Andaman & Nicobar Islands",
    "36": "Telangana",
    "37": "Andhra Pradesh",
    "38": "Ladakh",
    "97": "Other Territory",
    "99": "Centre Jurisdiction",
}

_GSTIN_CHARSET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_PAN_RE = re.compile(r"^[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]$")
_IFSC_RE = re.compile(r"^[A-Z]{4}0[A-Z0-9]{6}$")
_MOBILE_RE = re.compile(r"^(?:\+?91|0)?([6-9]\d{9})$")
_VPA_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.\-_]{1,63}@[a-zA-Z][a-zA-Z0-9]{1,31}$")

# Common NPCI/PSP handles to boost confidence when distinguishing UPI VPAs from emails.
KNOWN_UPI_HANDLES = frozenset(
    {
        "upi",
        "okicici",
        "okhdfcbank",
        "okaxis",
        "oksbi",
        "ybl",
        "ibl",
        "axl",
        "paytm",
        "ptyes",
        "ptaxis",
        "ptsbi",
        "pthdfc",
        "apl",
        "icici",
        "sbi",
        "hdfcbank",
        "axisbank",
        "kotak",
        "federal",
        "indus",
        "barodampay",
        "idfcbank",
        "jupiteraxis",
        "sliceaxis",
        "naviaxis",
        "fam",
        "freecharge",
        "airtel",
        "jio",
        "waicici",
        "wahdfcbank",
        "wasbi",
        "waaxis",
    }
)


@dataclass(frozen=True)
class PANInfo:
    """Decoded details for a valid Indian PAN."""

    pan: str
    entity_code: str
    entity_type: str
    surname_or_name_initial: str


@dataclass(frozen=True)
class GSTINInfo:
    """Decoded details for a valid 15-character Indian GSTIN."""

    gstin: str
    state_code: str
    state_name: str
    pan: str
    entity_number: str


def compute_verhoeff_digit(digits_without_check: str) -> str:
    """Compute the trailing Verhoeff check digit for a numeric string."""
    if not digits_without_check.isdigit():
        raise ValueError("Input must contain only ASCII digits.")
    c = 0
    for idx, ch in enumerate(reversed(digits_without_check)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(idx + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


def validate_aadhaar(value: str) -> bool:
    """Return True if value is a structurally and Verhoeff-valid Aadhaar number."""
    cleaned = re.sub(r"[\s-]+", "", value.strip())
    if len(cleaned) != 12 or not cleaned.isdigit():
        return False
    # UIDAI Aadhaar numbers never start with 0 or 1.
    if cleaned[0] in ("0", "1"):
        return False
    c = 0
    for idx, ch in enumerate(reversed(cleaned)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


def validate_pan(value: str) -> PANInfo | None:
    """Return PANInfo if value is a valid Indian PAN, else None."""
    cleaned = value.strip().upper()
    if not _PAN_RE.match(cleaned):
        return None
    entity_code = cleaned[3]
    return PANInfo(
        pan=cleaned,
        entity_code=entity_code,
        entity_type=_PAN_ENTITY_TYPES[entity_code],
        surname_or_name_initial=cleaned[4],
    )


def compute_gstin_check_digit(prefix_14: str) -> str:
    """Compute the Mod-36 GSTIN check character for a 14-character prefix."""
    cleaned = prefix_14.strip().upper()
    if len(cleaned) != 14 or any(ch not in _GSTIN_CHARSET for ch in cleaned):
        raise ValueError("GSTIN prefix must be 14 alphanumeric characters.")
    total = 0
    for idx, ch in enumerate(cleaned):
        factor = 1 if idx % 2 == 0 else 2
        product = _GSTIN_CHARSET.index(ch) * factor
        total += (product // 36) + (product % 36)
    check_val = (36 - (total % 36)) % 36
    return _GSTIN_CHARSET[check_val]


def validate_gstin(value: str) -> GSTINInfo | None:
    """Return GSTINInfo if value is a valid Indian GSTIN with valid Mod-36 check digit."""
    cleaned = value.strip().upper()
    if len(cleaned) != 15 or any(ch not in _GSTIN_CHARSET for ch in cleaned):
        return None
    state_code = cleaned[:2]
    state_name = _GST_STATES.get(state_code)
    if state_name is None:
        return None
    pan_part = cleaned[2:12]
    if validate_pan(pan_part) is None:
        return None
    if cleaned[12] == "0":
        return None
    if cleaned[13] != "Z":
        return None
    if compute_gstin_check_digit(cleaned[:14]) != cleaned[14]:
        return None
    return GSTINInfo(
        gstin=cleaned,
        state_code=state_code,
        state_name=state_name,
        pan=pan_part,
        entity_number=cleaned[12],
    )


def validate_ifsc(value: str) -> bool:
    """Return True if value matches RBI IFSC code format (AAAA0BBBBBB)."""
    return bool(_IFSC_RE.match(value.strip().upper()))


def validate_indian_mobile(value: str) -> str | None:
    """Normalize and validate an Indian mobile number; returns +91XXXXXXXXXX or None."""
    cleaned = re.sub(r"[\s\-()]+", "", value.strip())
    match = _MOBILE_RE.match(cleaned)
    if not match:
        return None
    return f"+91{match.group(1)}"


def validate_upi_vpa(value: str, *, require_known_handle: bool = False) -> bool:
    """Return True if value is a valid UPI Virtual Payment Address (handle@psp)."""
    cleaned = value.strip()
    if "." in cleaned.split("@")[-1]:
        # Domain-like suffixes (e.g. gmail.com) are email addresses, not UPI VPAs.
        return False
    if not _VPA_RE.match(cleaned):
        return False
    psp = cleaned.split("@", 1)[1].lower()
    if require_known_handle and psp not in KNOWN_UPI_HANDLES:
        return False
    return True
