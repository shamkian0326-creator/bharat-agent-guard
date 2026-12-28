"""DPDP Act purpose-bound consent artifact signing and verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Iterable


class ConsentError(ValueError):
    """Raised when a DPDP consent artifact fails signature, expiry, or purpose checks."""


@dataclass(frozen=True)
class ConsentArtifact:
    """Signed DPDP consent token binding a Data Principal to explicit purposes."""

    consent_id: str
    principal_id: str
    fiduciary_id: str
    purposes: tuple[str, ...]
    issued_at: int
    expires_at: int
    language: str = "en"
    signature: str = ""

    def canonical_payload(self) -> bytes:
        body = {
            "consent_id": self.consent_id,
            "principal_id": self.principal_id,
            "fiduciary_id": self.fiduciary_id,
            "purposes": list(self.purposes),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "language": self.language,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _to_bytes(secret: str | bytes) -> bytes:
    return secret.encode("utf-8") if isinstance(secret, str) else secret


def sign_consent_artifact(
    artifact: ConsentArtifact,
    secret: str | bytes,
) -> ConsentArtifact:
    """Return a copy of artifact populated with an HMAC-SHA256 signature."""
    sig = hmac.new(_to_bytes(secret), artifact.canonical_payload(), hashlib.sha256).hexdigest()
    return ConsentArtifact(
        consent_id=artifact.consent_id,
        principal_id=artifact.principal_id,
        fiduciary_id=artifact.fiduciary_id,
        purposes=tuple(artifact.purposes),
        issued_at=artifact.issued_at,
        expires_at=artifact.expires_at,
        language=artifact.language,
        signature=sig,
    )


def verify_consent_artifact(
    artifact: ConsentArtifact,
    *,
    secret: str | bytes,
    required_purpose: str,
    revoked_consent_ids: Iterable[str] = (),
    now: int | None = None,
) -> bool:
    """Verify HMAC integrity, expiry, withdrawal status, and purpose binding."""
    current_ts = int(time.time()) if now is None else now
    if not artifact.signature:
        raise ConsentError("Missing consent artifact signature.")

    expected_sig = hmac.new(
        _to_bytes(secret), artifact.canonical_payload(), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected_sig, artifact.signature):
        raise ConsentError("Invalid consent artifact signature.")

    if artifact.consent_id in set(revoked_consent_ids):
        raise ConsentError(f"Consent {artifact.consent_id} has been withdrawn.")

    if current_ts < artifact.issued_at:
        raise ConsentError("Consent artifact issued_at is in the future.")

    if current_ts > artifact.expires_at:
        raise ConsentError(f"Consent {artifact.consent_id} has expired.")

    if required_purpose not in artifact.purposes:
        raise ConsentError(
            f"Consent {artifact.consent_id} does not authorize purpose '{required_purpose}'."
        )

    return True
