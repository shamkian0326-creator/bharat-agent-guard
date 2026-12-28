"""Unified AI agent middleware combining DPDP consent, PII redaction, and UPI mandate checks."""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Iterable

from bharat_agent_guard.consent import ConsentArtifact, ConsentError, verify_consent_artifact
from bharat_agent_guard.redactor import PIIMatch, RedactionMode, redact_payload, redact_text
from bharat_agent_guard.upi_policy import MandatePolicy, MandateVerdict, evaluate_agent_mandate


@dataclass(frozen=True)
class GuardDecision:
    """Audit-ready outcome of inspecting an agent prompt or tool invocation."""

    allowed: bool
    sanitized_prompt: str
    sanitized_tool_args: Any
    pii_findings: tuple[PIIMatch, ...]
    consent_verified: bool
    mandate_verdict: MandateVerdict | None
    block_reasons: tuple[str, ...]


class BharatAgentGuard:
    """Pre-LLM and pre-tool compliance guardrail for Indian AI & FinTech agents."""

    def __init__(
        self,
        *,
        consent_secret: str | bytes,
        redaction_mode: RedactionMode = "tokenize",
        token_secret: str | bytes | None = None,
        mandate_policy: MandatePolicy | None = None,
    ) -> None:
        self.consent_secret = consent_secret
        self.redaction_mode = redaction_mode
        self.token_secret = token_secret or consent_secret
        self.mandate_policy = mandate_policy

    def inspect_turn(
        self,
        *,
        prompt: str,
        required_purpose: str,
        consent: ConsentArtifact | None,
        tool_args: dict[str, Any] | None = None,
        revoked_consent_ids: Iterable[str] = (),
        spent_today_inr: Decimal = Decimal("0"),
        idempotency_key: str | None = None,
        now: int | None = None,
    ) -> GuardDecision:
        """Inspect prompt, consent artifact, tool arguments, and optional UPI payment intent."""
        block_reasons: list[str] = []

        consent_ok = False
        if consent is None:
            block_reasons.append("Missing DPDP consent artifact.")
        else:
            try:
                consent_ok = verify_consent_artifact(
                    consent,
                    secret=self.consent_secret,
                    required_purpose=required_purpose,
                    revoked_consent_ids=revoked_consent_ids,
                    now=now,
                )
            except ConsentError as exc:
                block_reasons.append(str(exc))

        prompt_res = redact_text(
            prompt,
            mode=self.redaction_mode,
            token_secret=self.token_secret,
        )
        sanitized_args, arg_matches = redact_payload(
            tool_args or {},
            mode=self.redaction_mode,
            token_secret=self.token_secret,
        )
        all_findings = tuple(list(prompt_res.matches) + arg_matches)

        mandate_verdict: MandateVerdict | None = None
        if isinstance(tool_args, dict) and "upi_uri" in tool_args:
            if self.mandate_policy is None:
                block_reasons.append("UPI payment attempted without an active MandatePolicy.")
            else:
                mandate_verdict = evaluate_agent_mandate(
                    str(tool_args["upi_uri"]),
                    self.mandate_policy,
                    spent_today_inr=spent_today_inr,
                    idempotency_key=idempotency_key,
                )
                if not mandate_verdict.allowed:
                    block_reasons.extend(mandate_verdict.reasons)

        return GuardDecision(
            allowed=len(block_reasons) == 0,
            sanitized_prompt=prompt_res.sanitized_text,
            sanitized_tool_args=sanitized_args,
            pii_findings=all_findings,
            consent_verified=consent_ok,
            mandate_verdict=mandate_verdict,
            block_reasons=tuple(block_reasons),
        )
