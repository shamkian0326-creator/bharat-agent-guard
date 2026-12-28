"""Unit tests for UPI intent parsing, mandate policy, and unified guard."""

import unittest
from decimal import Decimal

from bharat_agent_guard.consent import ConsentArtifact, sign_consent_artifact
from bharat_agent_guard.guard import BharatAgentGuard
from bharat_agent_guard.upi_policy import MandatePolicy, evaluate_agent_mandate, parse_upi_intent
from bharat_agent_guard.validators import compute_verhoeff_digit


class UPIAndGuardTests(unittest.TestCase):
    def test_parse_upi_intent_validation(self) -> None:
        intent = parse_upi_intent(
            "upi://pay?pa=store@okicici&pn=Kirana%20Mart&am=199.50&tr=TXN-1&cu=INR"
        )
        self.assertEqual(intent.payee_vpa, "store@okicici")
        self.assertEqual(intent.amount, Decimal("199.50"))

        with self.assertRaises(ValueError):
            parse_upi_intent("upi://pay?pa=store@okicici&pn=Store&am=10.123")

        with self.assertRaises(ValueError):
            parse_upi_intent("upi://pay?pa=store@okicici&pn=Store&pa=attacker@ybl")

    def test_mandate_policy_and_guard_turn(self) -> None:
        secret = "guard-secret"
        consent = sign_consent_artifact(
            ConsentArtifact(
                consent_id="cns_55",
                principal_id="p_55",
                fiduciary_id="agent_app",
                purposes=("upi_checkout",),
                issued_at=1_000,
                expires_at=5_000,
            ),
            secret=secret,
        )
        policy = MandatePolicy(
            max_per_txn_inr=Decimal("1000.00"),
            max_daily_inr=Decimal("2500.00"),
            allowed_payee_vpas=frozenset({"store@okicici"}),
        )
        guard = BharatAgentGuard(consent_secret=secret, mandate_policy=policy)

        aadhaar = "23456789012" + compute_verhoeff_digit("23456789012")
        ok = guard.inspect_turn(
            prompt=f"Process order for Aadhaar {aadhaar}",
            required_purpose="upi_checkout",
            consent=consent,
            tool_args={
                "upi_uri": "upi://pay?pa=store@okicici&pn=Store&am=500.00&tr=ORD-1&cu=INR"
            },
            spent_today_inr=Decimal("1000.00"),
            idempotency_key="idem-ord-0001",
            now=2_000,
        )
        self.assertTrue(ok.allowed)
        self.assertTrue(ok.consent_verified)
        self.assertNotIn(aadhaar, ok.sanitized_prompt)

        over_daily = evaluate_agent_mandate(
            "upi://pay?pa=store@okicici&pn=Store&am=600.00&tr=ORD-2&cu=INR",
            policy,
            spent_today_inr=Decimal("2000.00"),
            idempotency_key="idem-ord-0002",
        )
        self.assertFalse(over_daily.allowed)


if __name__ == "__main__":
    unittest.main()
