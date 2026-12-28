"""NPCI-aligned UPI Intent URI parsing and delegated AI agent mandate policy enforcement."""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from urllib.parse import parse_qsl, urlparse

from bharat_agent_guard.validators import validate_upi_vpa


@dataclass(frozen=True)
class UPIIntent:
    """Parsed and validated fields from a `upi://pay?...` URI."""

    payee_vpa: str
    payee_name: str
    amount: Decimal | None
    currency: str
    txn_ref: str | None
    note: str | None
    merchant_code: str | None
    raw_uri: str


@dataclass(frozen=True)
class MandatePolicy:
    """Safety policy bounds for autonomous or delegated agent UPI payments."""

    max_per_txn_inr: Decimal
    max_daily_inr: Decimal
    allowed_payee_vpas: frozenset[str] = frozenset()
    require_txn_ref: bool = True


@dataclass(frozen=True)
class MandateVerdict:
    """Result of evaluating a UPI intent against a MandatePolicy."""

    allowed: bool
    reasons: tuple[str, ...]
    intent: UPIIntent | None = None


def parse_upi_intent(uri: str) -> UPIIntent:
    """Parse and validate a NPCI UPI intent string (`upi://pay?...`)."""
    raw = uri.strip()
    parsed = urlparse(raw)
    if parsed.scheme.lower() != "upi" or parsed.netloc.lower() != "pay":
        raise ValueError("UPI intent must begin with 'upi://pay?'.")

    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    seen_keys: set[str] = set()
    params: dict[str, str] = {}
    for key, val in pairs:
        if key in seen_keys:
            raise ValueError(f"Duplicate UPI parameter detected: '{key}'.")
        seen_keys.add(key)
        params[key] = val

    pa = params.get("pa", "").strip()
    pn = params.get("pn", "").strip()
    if not pa or not validate_upi_vpa(pa):
        raise ValueError("Invalid or missing payee VPA ('pa').")
    if not pn:
        raise ValueError("Missing payee name ('pn').")

    cu = params.get("cu", "INR").strip().upper()
    if cu != "INR":
        raise ValueError(f"Unsupported UPI currency '{cu}'; expected 'INR'.")

    amount: Decimal | None = None
    if "am" in params and params["am"].strip() != "":
        try:
            amount = Decimal(params["am"].strip())
        except InvalidOperation as exc:
            raise ValueError("Invalid UPI amount ('am').") from exc
        if amount <= Decimal("0"):
            raise ValueError("UPI amount ('am') must be greater than zero.")
        exponent = amount.as_tuple().exponent
        if isinstance(exponent, int) and exponent < -2:
            raise ValueError("UPI amount ('am') supports at most 2 decimal places.")

    return UPIIntent(
        payee_vpa=pa,
        payee_name=pn,
        amount=amount,
        currency=cu,
        txn_ref=params.get("tr") or None,
        note=params.get("tn") or None,
        merchant_code=params.get("mc") or None,
        raw_uri=raw,
    )


def evaluate_agent_mandate(
    upi_uri: str,
    policy: MandatePolicy,
    *,
    spent_today_inr: Decimal = Decimal("0"),
    idempotency_key: str | None = None,
) -> MandateVerdict:
    """Validate a UPI payment intent against delegated agent spending guardrails."""
    reasons: list[str] = []
    try:
        intent = parse_upi_intent(upi_uri)
    except ValueError as exc:
        return MandateVerdict(allowed=False, reasons=(str(exc),), intent=None)

    if not idempotency_key or len(idempotency_key.strip()) < 8:
        reasons.append("Missing or too-short idempotency_key (minimum 8 chars).")

    if policy.require_txn_ref and not intent.txn_ref:
        reasons.append("Missing required transaction reference ('tr') in UPI intent.")

    if intent.amount is None:
        reasons.append("Delegated agent payment requires an explicit fixed amount ('am').")
    else:
        if intent.amount > policy.max_per_txn_inr:
            reasons.append(
                f"Amount INR {intent.amount} exceeds per-transaction cap INR {policy.max_per_txn_inr}."
            )
        if spent_today_inr + intent.amount > policy.max_daily_inr:
            reasons.append(
                f"Cumulative daily spend INR {spent_today_inr + intent.amount} exceeds cap INR {policy.max_daily_inr}."
            )

    if policy.allowed_payee_vpas and intent.payee_vpa.lower() not in {
        v.lower() for v in policy.allowed_payee_vpas
    }:
        reasons.append(f"Payee VPA '{intent.payee_vpa}' is not in the approved mandate allowlist.")

    return MandateVerdict(
        allowed=len(reasons) == 0,
        reasons=tuple(reasons),
        intent=intent,
    )
