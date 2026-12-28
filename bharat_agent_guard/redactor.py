"""DPDP-aligned Indian PII scanner and redactor for AI prompts, tool inputs, and logs."""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from typing import Any, Literal

from bharat_agent_guard.validators import (
    KNOWN_UPI_HANDLES,
    validate_aadhaar,
    validate_gstin,
    validate_ifsc,
    validate_indian_mobile,
    validate_pan,
    validate_upi_vpa,
)

RedactionMode = Literal["mask", "redact", "tokenize"]

_CANDIDATE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("GSTIN", re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b")),
    ("PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")),
    ("IFSC", re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")),
    ("AADHAAR", re.compile(r"(?<!\d)(?:[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4})(?!\d)")),
    (
        "IN_MOBILE",
        re.compile(r"(?<!\d)(?:\+91[\s-]?|91[\s-]?|0)?[6-9]\d{9}(?!\d)"),
    ),
    ("UPI_VPA", re.compile(r"\b[a-zA-Z0-9][a-zA-Z0-9.\-_]{1,63}@[a-zA-Z][a-zA-Z0-9]{1,31}\b")),
]


@dataclass(frozen=True)
class PIIMatch:
    """Represents a validated Indian PII finding inside text."""

    entity_type: str
    value: str
    start: int
    end: int
    masked_preview: str


@dataclass(frozen=True)
class RedactionResult:
    """Result of scanning and redacting text."""

    original_length: int
    sanitized_text: str
    matches: tuple[PIIMatch, ...]

    @property
    def has_pii(self) -> bool:
        return bool(self.matches)


def _preview_mask(entity_type: str, raw: str) -> str:
    compact = re.sub(r"\s+", "", raw)
    if len(compact) <= 4:
        return "*" * len(compact)
    if entity_type == "UPI_VPA" and "@" in compact:
        user, psp = compact.split("@", 1)
        head = user[:2] if len(user) > 2 else user[0]
        return f"{head}***@{psp}"
    return f"{'X' * (len(compact) - 4)}{compact[-4:]}"


def _is_valid_candidate(entity_type: str, raw: str) -> bool:
    if entity_type == "GSTIN":
        return validate_gstin(raw) is not None
    if entity_type == "PAN":
        return validate_pan(raw) is not None
    if entity_type == "IFSC":
        return validate_ifsc(raw)
    if entity_type == "AADHAAR":
        return validate_aadhaar(raw)
    if entity_type == "IN_MOBILE":
        return validate_indian_mobile(raw) is not None
    if entity_type == "UPI_VPA":
        psp = raw.split("@", 1)[1].lower()
        return validate_upi_vpa(raw) and (psp in KNOWN_UPI_HANDLES or len(psp) <= 12)
    return False


def scan_text(text: str) -> list[PIIMatch]:
    """Find validated Indian PII entities in text without overlapping spans."""
    raw_matches: list[PIIMatch] = []
    occupied: list[tuple[int, int]] = []

    for entity_type, pattern in _CANDIDATE_PATTERNS:
        for match in pattern.finditer(text):
            start, end = match.span()
            if any(not (end <= s or start >= e) for s, e in occupied):
                continue
            value = match.group(0)
            if not _is_valid_candidate(entity_type, value):
                continue
            occupied.append((start, end))
            raw_matches.append(
                PIIMatch(
                    entity_type=entity_type,
                    value=value,
                    start=start,
                    end=end,
                    masked_preview=_preview_mask(entity_type, value),
                )
            )

    raw_matches.sort(key=lambda item: item.start)
    return raw_matches


def _replacement_for(
    match: PIIMatch,
    mode: RedactionMode,
    token_secret: bytes | None,
) -> str:
    if mode == "mask":
        return match.masked_preview
    if mode == "redact":
        return f"[REDACTED:{match.entity_type}]"
    if mode == "tokenize":
        if not token_secret:
            raise ValueError("token_secret is required when mode='tokenize'.")
        normalized = re.sub(r"[\s-]+", "", match.value).upper()
        digest = hmac.new(token_secret, normalized.encode("utf-8"), hashlib.sha256).hexdigest()[:10]
        return f"[TOK:{match.entity_type}:{digest}]"
    raise ValueError(f"Unsupported redaction mode: {mode}")


def redact_text(
    text: str,
    *,
    mode: RedactionMode = "redact",
    token_secret: str | bytes | None = None,
) -> RedactionResult:
    """Scan and sanitize Indian PII inside a string."""
    secret_bytes = (
        token_secret.encode("utf-8") if isinstance(token_secret, str) else token_secret
    )
    matches = scan_text(text)
    if not matches:
        return RedactionResult(
            original_length=len(text),
            sanitized_text=text,
            matches=(),
        )

    chunks: list[str] = []
    cursor = 0
    for item in matches:
        chunks.append(text[cursor : item.start])
        chunks.append(_replacement_for(item, mode, secret_bytes))
        cursor = item.end
    chunks.append(text[cursor:])

    return RedactionResult(
        original_length=len(text),
        sanitized_text="".join(chunks),
        matches=tuple(matches),
    )


def redact_payload(
    payload: Any,
    *,
    mode: RedactionMode = "redact",
    token_secret: str | bytes | None = None,
) -> tuple[Any, list[PIIMatch]]:
    """Recursively sanitize Indian PII in dicts, lists, and strings."""
    collected: list[PIIMatch] = []

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            res = redact_text(node, mode=mode, token_secret=token_secret)
            collected.extend(res.matches)
            return res.sanitized_text
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, tuple):
            return tuple(_walk(item) for item in node)
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        return node

    sanitized = _walk(payload)
    return sanitized, collected
