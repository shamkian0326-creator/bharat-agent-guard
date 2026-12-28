"""Command-line interface for bharat-agent-guard."""

from __future__ import annotations

import argparse
import json
import sys
import time
from decimal import Decimal

from bharat_agent_guard.consent import ConsentArtifact, sign_consent_artifact
from bharat_agent_guard.guard import BharatAgentGuard
from bharat_agent_guard.redactor import redact_text
from bharat_agent_guard.upi_policy import MandatePolicy, evaluate_agent_mandate
from bharat_agent_guard.validators import (
    compute_gstin_check_digit,
    compute_verhoeff_digit,
    validate_aadhaar,
    validate_gstin,
    validate_ifsc,
    validate_indian_mobile,
    validate_pan,
    validate_upi_vpa,
)


def _cmd_scan(args: argparse.Namespace) -> int:
    text = sys.stdin.read() if args.text == "-" else args.text
    result = redact_text(text, mode=args.mode, token_secret=args.secret)
    output = {
        "has_pii": result.has_pii,
        "finding_count": len(result.matches),
        "entities": [
            {"type": m.entity_type, "preview": m.masked_preview, "span": [m.start, m.end]}
            for m in result.matches
        ],
        "sanitized_text": result.sanitized_text,
    }
    print(json.dumps(output, indent=2))
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    kind = args.kind.lower()
    val = args.value
    payload: dict[str, object]
    if kind == "aadhaar":
        payload = {"valid": validate_aadhaar(val)}
    elif kind == "pan":
        info = validate_pan(val)
        payload = {
            "valid": info is not None,
            "entity_type": info.entity_type if info else None,
        }
    elif kind == "gstin":
        info = validate_gstin(val)
        payload = {
            "valid": info is not None,
            "state": info.state_name if info else None,
            "pan": info.pan if info else None,
        }
    elif kind == "ifsc":
        payload = {"valid": validate_ifsc(val)}
    elif kind == "mobile":
        norm = validate_indian_mobile(val)
        payload = {"valid": norm is not None, "normalized": norm}
    elif kind == "vpa":
        payload = {"valid": validate_upi_vpa(val)}
    else:
        print(f"Unsupported identifier kind: {args.kind}", file=sys.stderr)
        return 2
    print(json.dumps(payload, indent=2))
    return 0 if payload["valid"] else 1


def _cmd_upi_check(args: argparse.Namespace) -> int:
    policy = MandatePolicy(
        max_per_txn_inr=Decimal(args.max_txn),
        max_daily_inr=Decimal(args.max_daily),
        allowed_payee_vpas=frozenset(args.allow_vpa or []),
    )
    verdict = evaluate_agent_mandate(
        args.uri,
        policy,
        spent_today_inr=Decimal(args.spent_today),
        idempotency_key=args.idempotency_key,
    )
    print(
        json.dumps(
            {
                "allowed": verdict.allowed,
                "reasons": list(verdict.reasons),
                "payee_vpa": verdict.intent.payee_vpa if verdict.intent else None,
                "amount_inr": str(verdict.intent.amount)
                if verdict.intent and verdict.intent.amount is not None
                else None,
            },
            indent=2,
        )
    )
    return 0 if verdict.allowed else 1


def _cmd_demo(_: argparse.Namespace) -> int:
    # Build synthetic valid identifiers dynamically for a safe self-contained demo.
    aadhaar_base = "23456789012"
    synthetic_aadhaar = aadhaar_base + compute_verhoeff_digit(aadhaar_base)
    gstin_prefix = "27ABCPD1234F1Z"
    synthetic_gstin = gstin_prefix + compute_gstin_check_digit(gstin_prefix)

    now = int(time.time())
    secret = "demo-fiduciary-hmac-key"
    consent = sign_consent_artifact(
        ConsentArtifact(
            consent_id="cns_ondc_987",
            principal_id="usr_42",
            fiduciary_id="ondc-buyer-copilot",
            purposes=("ondc_order_assist", "upi_checkout"),
            issued_at=now - 60,
            expires_at=now + 3600,
        ),
        secret=secret,
    )
    guard = BharatAgentGuard(
        consent_secret=secret,
        redaction_mode="tokenize",
        mandate_policy=MandatePolicy(
            max_per_txn_inr=Decimal("2000.00"),
            max_daily_inr=Decimal("5000.00"),
            allowed_payee_vpas=frozenset({"kirana.mart@okicici"}),
        ),
    )
    decision = guard.inspect_turn(
        prompt=(
            f"Verify GSTIN {synthetic_gstin}, PAN ABCPD1234F, Aadhaar {synthetic_aadhaar}, "
            "phone +91 9876543210 and pay kirana.mart@okicici."
        ),
        required_purpose="upi_checkout",
        consent=consent,
        tool_args={
            "upi_uri": "upi://pay?pa=kirana.mart@okicici&pn=Kirana%20Mart&am=499.00&tr=ONDC-1042&cu=INR",
            "settlement_ifsc": "ICIC0001234",
        },
        spent_today_inr=Decimal("1000.00"),
        idempotency_key="idem-ondc-1042",
        now=now,
    )
    print(
        json.dumps(
            {
                "allowed": decision.allowed,
                "consent_verified": decision.consent_verified,
                "pii_detected_types": [m.entity_type for m in decision.pii_findings],
                "sanitized_prompt": decision.sanitized_prompt,
                "sanitized_tool_args": decision.sanitized_tool_args,
                "block_reasons": list(decision.block_reasons),
            },
            indent=2,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bharat-guard",
        description="India DPDP PII guardrails, consent verification, and UPI mandate policy CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan and sanitize Indian PII in text (or '-' for stdin).")
    p_scan.add_argument("text", help="Input string or '-' to read from stdin.")
    p_scan.add_argument("--mode", choices=["mask", "redact", "tokenize"], default="redact")
    p_scan.add_argument("--secret", default="local-dev-secret")
    p_scan.set_defaults(func=_cmd_scan)

    p_val = sub.add_parser("validate", help="Validate an Indian regulatory/DPI identifier.")
    p_val.add_argument("kind", choices=["aadhaar", "pan", "gstin", "ifsc", "mobile", "vpa"])
    p_val.add_argument("value")
    p_val.set_defaults(func=_cmd_validate)

    p_upi = sub.add_parser("upi-check", help="Evaluate a UPI intent URI against mandate limits.")
    p_upi.add_argument("uri")
    p_upi.add_argument("--max-txn", default="2000.00")
    p_upi.add_argument("--max-daily", default="5000.00")
    p_upi.add_argument("--spent-today", default="0.00")
    p_upi.add_argument("--idempotency-key", default="idem-cli-check-01")
    p_upi.add_argument("--allow-vpa", action="append")
    p_upi.set_defaults(func=_cmd_upi_check)

    p_demo = sub.add_parser("demo", help="Run an end-to-end synthetic ONDC/UPI agent guardrail demo.")
    p_demo.set_defaults(func=_cmd_demo)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
