"""Runnable example showing bharat-agent-guard protecting an ONDC + UPI AI assistant."""

from __future__ import annotations

import sys
import time
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from bharat_agent_guard import (
    BharatAgentGuard,
    ConsentArtifact,
    MandatePolicy,
    compute_gstin_check_digit,
    compute_verhoeff_digit,
    sign_consent_artifact,
)


def main() -> None:
    aadhaar_base = "23456789012"
    synthetic_aadhaar = aadhaar_base + compute_verhoeff_digit(aadhaar_base)
    gstin_prefix = "29ABCPD1234F1Z"
    synthetic_gstin = gstin_prefix + compute_gstin_check_digit(gstin_prefix)

    now = int(time.time())
    secret = "example-signing-key"

    consent = sign_consent_artifact(
        ConsentArtifact(
            consent_id="cns_2026_001",
            principal_id="cust_bengaluru_88",
            fiduciary_id="bharat-copilot",
            purposes=("kyc_assist", "upi_checkout"),
            issued_at=now - 30,
            expires_at=now + 1800,
        ),
        secret=secret,
    )

    guard = BharatAgentGuard(
        consent_secret=secret,
        redaction_mode="tokenize",
        mandate_policy=MandatePolicy(
            max_per_txn_inr=Decimal("1500.00"),
            max_daily_inr=Decimal("4000.00"),
            allowed_payee_vpas=frozenset({"freshbasket@okhdfcbank"}),
        ),
    )

    allowed_turn = guard.inspect_turn(
        prompt=(
            f"Customer Aadhaar {synthetic_aadhaar}, PAN ABCPD1234F, GSTIN {synthetic_gstin}. "
            "Place ONDC grocery order."
        ),
        required_purpose="upi_checkout",
        consent=consent,
        tool_args={
            "upi_uri": "upi://pay?pa=freshbasket@okhdfcbank&pn=FreshBasket&am=650.00&tr=ORD-881&cu=INR",
            "bank_ifsc": "HDFC0000123",
        },
        spent_today_inr=Decimal("1000.00"),
        idempotency_key="idem-ord-881",
        now=now,
    )

    print("=== Turn 1 (Authorized & Sanitized) ===")
    print("Allowed:", allowed_turn.allowed)
    print("Sanitized Prompt:", allowed_turn.sanitized_prompt)
    print("Sanitized Tool Args:", allowed_turn.sanitized_tool_args)

    blocked_turn = guard.inspect_turn(
        prompt="Pay ₹3000 to unknown merchant.",
        required_purpose="upi_checkout",
        consent=consent,
        tool_args={
            "upi_uri": "upi://pay?pa=unknown@ybl&pn=Unknown&am=3000.00&tr=ORD-882&cu=INR"
        },
        spent_today_inr=Decimal("1000.00"),
        idempotency_key="idem-ord-882",
        now=now,
    )

    print("\n=== Turn 2 (Blocked Mandate Violation) ===")
    print("Allowed:", blocked_turn.allowed)
    print("Block Reasons:", blocked_turn.block_reasons)


if __name__ == "__main__":
    main()
