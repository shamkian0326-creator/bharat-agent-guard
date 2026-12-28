"""Bharat Agent Guard: India DPDP PII guardrails, consent verification, and UPI mandate policy."""

from bharat_agent_guard.consent import (
    ConsentArtifact,
    ConsentError,
    sign_consent_artifact,
    verify_consent_artifact,
)
from bharat_agent_guard.guard import BharatAgentGuard, GuardDecision
from bharat_agent_guard.redactor import PIIMatch, RedactionResult, redact_payload, redact_text, scan_text
from bharat_agent_guard.upi_policy import (
    MandatePolicy,
    MandateVerdict,
    UPIIntent,
    evaluate_agent_mandate,
    parse_upi_intent,
)
from bharat_agent_guard.validators import (
    GSTINInfo,
    PANInfo,
    compute_gstin_check_digit,
    compute_verhoeff_digit,
    validate_aadhaar,
    validate_gstin,
    validate_ifsc,
    validate_indian_mobile,
    validate_pan,
    validate_upi_vpa,
)

__all__ = [
    "BharatAgentGuard",
    "ConsentArtifact",
    "ConsentError",
    "GSTINInfo",
    "GuardDecision",
    "MandatePolicy",
    "MandateVerdict",
    "PANInfo",
    "PIIMatch",
    "RedactionResult",
    "UPIIntent",
    "compute_gstin_check_digit",
    "compute_verhoeff_digit",
    "evaluate_agent_mandate",
    "parse_upi_intent",
    "redact_payload",
    "redact_text",
    "scan_text",
    "sign_consent_artifact",
    "validate_aadhaar",
    "validate_gstin",
    "validate_ifsc",
    "validate_indian_mobile",
    "validate_pan",
    "validate_upi_vpa",
    "verify_consent_artifact",
]

__version__ = "0.1.0"
