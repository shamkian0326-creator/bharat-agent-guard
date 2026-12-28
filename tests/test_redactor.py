"""Unit tests for PII scanning and redaction."""

import unittest

from bharat_agent_guard.redactor import redact_payload, redact_text, scan_text
from bharat_agent_guard.validators import compute_gstin_check_digit, compute_verhoeff_digit


class RedactorTests(unittest.TestCase):
    def test_scan_ignores_false_positive_12_digit_number(self) -> None:
        base = "34567890123"
        valid_aadhaar = base + compute_verhoeff_digit(base)
        bad_digit = "0" if valid_aadhaar[-1] != "0" else "1"
        fake_aadhaar = valid_aadhaar[:-1] + bad_digit

        matches = scan_text(f"Order {fake_aadhaar} vs Aadhaar {valid_aadhaar}")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].entity_type, "AADHAAR")
        self.assertEqual(matches[0].value, valid_aadhaar)

    def test_deterministic_tokenization_and_payload_walk(self) -> None:
        gstin_prefix = "29ABCPD1234K1Z"
        gstin = gstin_prefix + compute_gstin_check_digit(gstin_prefix)
        text = f"Verify PAN ABCPD1234K, GSTIN {gstin}, IFSC SBIN0000300, VPA shop@ybl"
        res1 = redact_text(text, mode="tokenize", token_secret="unit-test-secret")
        res2 = redact_text(text, mode="tokenize", token_secret="unit-test-secret")

        self.assertEqual(res1.sanitized_text, res2.sanitized_text)
        self.assertNotIn("ABCPD1234K", res1.sanitized_text)
        self.assertNotIn(gstin, res1.sanitized_text)
        self.assertIn("[TOK:PAN:", res1.sanitized_text)
        self.assertIn("[TOK:GSTIN:", res1.sanitized_text)

        sanitized, found = redact_payload(
            {"customer": {"mobile": "+91 9876543210"}, "notes": ["IFSC SBIN0000300"]},
            mode="redact",
        )
        self.assertEqual(sanitized["customer"]["mobile"], "[REDACTED:IN_MOBILE]")
        self.assertEqual(sanitized["notes"][0], "IFSC [REDACTED:IFSC]")
        self.assertEqual(len(found), 2)


if __name__ == "__main__":
    unittest.main()
