"""Unit tests for DPDP consent artifact signing and verification."""

import unittest

from bharat_agent_guard.consent import (
    ConsentArtifact,
    ConsentError,
    sign_consent_artifact,
    verify_consent_artifact,
)


class ConsentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = "dpdp-test-secret"
        self.base = ConsentArtifact(
            consent_id="cns_100",
            principal_id="user_1",
            fiduciary_id="fiduciary_1",
            purposes=("kyc_assist", "upi_checkout"),
            issued_at=1_000,
            expires_at=2_000,
        )
        self.signed = sign_consent_artifact(self.base, self.secret)

    def test_valid_consent_passes(self) -> None:
        self.assertTrue(
            verify_consent_artifact(
                self.signed,
                secret=self.secret,
                required_purpose="upi_checkout",
                now=1_500,
            )
        )

    def test_tampered_or_wrong_purpose_or_revoked_raises(self) -> None:
        tampered = ConsentArtifact(
            consent_id=self.signed.consent_id,
            principal_id="attacker",
            fiduciary_id=self.signed.fiduciary_id,
            purposes=self.signed.purposes,
            issued_at=self.signed.issued_at,
            expires_at=self.signed.expires_at,
            signature=self.signed.signature,
        )
        with self.assertRaises(ConsentError):
            verify_consent_artifact(
                tampered, secret=self.secret, required_purpose="upi_checkout", now=1_500
            )

        with self.assertRaises(ConsentError):
            verify_consent_artifact(
                self.signed, secret=self.secret, required_purpose="ad_targeting", now=1_500
            )

        with self.assertRaises(ConsentError):
            verify_consent_artifact(
                self.signed,
                secret=self.secret,
                required_purpose="upi_checkout",
                revoked_consent_ids={"cns_100"},
                now=1_500,
            )

        with self.assertRaises(ConsentError):
            verify_consent_artifact(
                self.signed, secret=self.secret, required_purpose="upi_checkout", now=2_500
            )


if __name__ == "__main__":
    unittest.main()
