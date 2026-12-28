"""Unit tests for Indian regulatory and DPI validators."""

import unittest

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


class ValidatorTests(unittest.TestCase):
    def test_aadhaar_verhoeff_checksum(self) -> None:
        base = "23456789012"
        valid = base + compute_verhoeff_digit(base)
        self.assertTrue(validate_aadhaar(valid))
        self.assertTrue(validate_aadhaar(f"{valid[:4]} {valid[4:8]} {valid[8:]}"))
        # Flip last digit -> invalid checksum
        bad_digit = "0" if valid[-1] != "0" else "1"
        self.assertFalse(validate_aadhaar(valid[:-1] + bad_digit))
        # Aadhaar cannot begin with 0 or 1
        zero_start = "13456789012" + compute_verhoeff_digit("13456789012")
        self.assertFalse(validate_aadhaar(zero_start))

    def test_pan_validation_and_entity_decoding(self) -> None:
        info = validate_pan("abcgd1234f")
        self.assertIsNotNone(info)
        assert info is not None
        self.assertEqual(info.pan, "ABCGD1234F")
        self.assertEqual(info.entity_type, "Government")

        indiv = validate_pan("ABCPD1234K")
        self.assertIsNotNone(indiv)
        assert indiv is not None
        self.assertEqual(indiv.entity_type, "Individual")
        self.assertIsNone(validate_pan("INVALID123"))

    def test_gstin_mod36_and_state_decoding(self) -> None:
        prefix = "27ABCPD1234K1Z"
        gstin = prefix + compute_gstin_check_digit(prefix)
        info = validate_gstin(gstin)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertEqual(info.state_name, "Maharashtra")
        self.assertEqual(info.pan, "ABCPD1234K")

        bad_check = "0" if gstin[-1] != "0" else "1"
        self.assertIsNone(validate_gstin(gstin[:-1] + bad_check))
        self.assertIsNone(validate_gstin("99" + gstin[2:]))  # Wrong check digit for altered state

    def test_ifsc_mobile_and_upi_vpa(self) -> None:
        self.assertTrue(validate_ifsc("HDFC0000123"))
        self.assertFalse(validate_ifsc("HDFC1000123"))

        self.assertEqual(validate_indian_mobile("+91 98765-43210"), "+919876543210")
        self.assertEqual(validate_indian_mobile("09876543210"), "+919876543210")
        self.assertIsNone(validate_indian_mobile("5876543210"))

        self.assertTrue(validate_upi_vpa("kirana.mart@okicici", require_known_handle=True))
        self.assertFalse(validate_upi_vpa("user@gmail.com"))
        self.assertFalse(validate_upi_vpa("user@custompsp", require_known_handle=True))


if __name__ == "__main__":
    unittest.main()
