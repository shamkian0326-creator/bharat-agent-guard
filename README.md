# Bharat Agent Guard

Zero-dependency **India DPDP PII guardrails, consent-artifact verification, and UPI agentic mandate policy engine** for AI agents, LLM pipelines, and FinTech/ONDC backends.

---

## Problem Statement

As Indian startups move AI agents into production across **customer support, WhatsApp/ONDC commerce, FinTech credit underwriting, and HealthTech**, engineering teams face three immediate failure modes:

1. **Silent Indian PII Leakage to LLMs & Logs:** Naive regexes either miss formatted Indian identifiers or produce noisy false positives on 12-digit order IDs and invoice references—exposing Aadhaar, PAN, GSTIN, IFSC, Indian mobile numbers, and UPI VPAs in violation of the **Digital Personal Data Protection (DPDP) Act**.
2. **Unbound Agent Tool Calls Without Consent Verification:** Autonomous assistants invoke downstream APIs without verifying whether a Data Principal's consent token is cryptographically signed, unexpired, non-withdrawn, and bound to the exact processing purpose.
3. **Unchecked Agentic UPI Payments:** With **NPCI UPI Circle / Unified Agent Protocol (UAP)** and conversational ONDC checkouts scaling across India, delegated payment calls need deterministic pre-execution checks for NPCI intent URI validity, strict `Decimal` INR precision, idempotency keys, daily/per-transaction INR caps, and payee allowlists.

`bharat-agent-guard` provides a **pure-Python (stdlib-only)** guardrail middleware and CLI that executes deterministically in microseconds before any prompt leaves your boundary or any payment tool fires.

---

## India Market & Tech Context

- **DPDP Act Readiness:** Built around purpose limitation, consent withdrawal propagation checks, and data minimization (`mask`, `redact`, or HMAC-keyed `tokenize` so multi-turn agents can correlate entities without ever seeing raw PII).
- **Population-Scale DPI Alignment:**
  - **UIDAI Aadhaar:** Validates 12-digit format, non-`0`/`1` prefix rule, and the **Verhoeff checksum** to eliminate false positives.
  - **Income Tax PAN:** Validates format and decodes entity category (`Individual`, `Company`, `HUF`, `Firm / LLP`, `Trust`, etc.).
  - **GSTN GSTIN:** Validates Indian state/UT code (`01`–`38`, `97`, `99`), embedded PAN, and the **Mod-36 check digit**.
  - **NPCI UPI:** Parses `upi://pay?...` intent URIs with duplicate-parameter protection, 2-decimal INR `Decimal` enforcement, VPA validation, and delegated agent mandate caps.

---

## Tech Stack

- **Language:** Python 3.10+ (100% standard library — zero third-party runtime dependencies)
- **Cryptography:** `hmac` + `hashlib` (SHA-256) for DPDP consent artifacts and deterministic PII tokenization
- **Arithmetic:** `decimal.Decimal` for INR monetary validation
- **Testing:** `unittest`

---

## Project Structure

```text
bharat-agent-guard/
├── bharat_agent_guard/
│   ├── __init__.py       # Public SDK exports
│   ├── validators.py     # Aadhaar (Verhoeff), PAN, GSTIN (Mod-36), IFSC, Mobile, UPI VPA
│   ├── redactor.py       # Non-overlapping scanner & mask/redact/tokenize engine
│   ├── consent.py        # DPDP HMAC-SHA256 consent artifact signing & verification
│   ├── upi_policy.py     # NPCI UPI intent parser & delegated mandate policy guard
│   ├── guard.py          # Unified BharatAgentGuard pre-LLM/pre-tool middleware
│   └── cli.py            # `bharat-guard` CLI tool
├── examples/
│   └── agent_pipeline_demo.py
└── tests/
    ├── test_validators.py
    ├── test_redactor.py
    ├── test_consent.py
    └── test_upi_and_guard.py
```

---

## Setup & Usage

### 1. Clone & Install (Editable or Direct)

```bash
git clone https://github.com/shamkian0326-creator/bharat-agent-guard.git
cd bharat-agent-guard
pip install -e .
```

*(Or run directly with `python3` without installing anything!)*

### 2. Run the End-to-End Demo & Test Suite

```bash
python3 -m unittest discover -s tests -v
python3 examples/agent_pipeline_demo.py
python3 -m bharat_agent_guard.cli demo
```

### 3. CLI Examples

```bash
# Scan & tokenize Indian PII in a prompt
python3 -m bharat_agent_guard.cli scan "Check PAN ABCPD1234K and IFSC SBIN0000300" --mode tokenize

# Validate an Indian identifier
python3 -m bharat_agent_guard.cli validate pan ABCPD1234K

# Evaluate a UPI payment intent against delegated agent mandate bounds
python3 -m bharat_agent_guard.cli upi-check \
  "upi://pay?pa=store@okicici&pn=Kirana%20Mart&am=499.00&tr=ORD-42&cu=INR" \
  --max-txn 1000 --max-daily 3000 --allow-vpa store@okicici
```

### 4. Python SDK Quickstart

```python
import time
from decimal import Decimal
from bharat_agent_guard import (
    BharatAgentGuard,
    ConsentArtifact,
    MandatePolicy,
    sign_consent_artifact,
)

now = int(time.time())
secret = "your-fiduciary-hmac-secret"

consent = sign_consent_artifact(
    ConsentArtifact(
        consent_id="cns_001",
        principal_id="user_42",
        fiduciary_id="ondc-copilot",
        purposes=("upi_checkout",),
        issued_at=now - 10,
        expires_at=now + 1800,
    ),
    secret=secret,
)

guard = BharatAgentGuard(
    consent_secret=secret,
    redaction_mode="tokenize",
    mandate_policy=MandatePolicy(
        max_per_txn_inr=Decimal("1500.00"),
        max_daily_inr=Decimal("5000.00"),
        allowed_payee_vpas=frozenset({"store@okicici"}),
    ),
)

decision = guard.inspect_turn(
    prompt="My PAN is ABCPD1234K and phone is +91 9876543210. Complete checkout.",
    required_purpose="upi_checkout",
    consent=consent,
    tool_args={
        "upi_uri": "upi://pay?pa=store@okicici&pn=Store&am=499.00&tr=ORD-42&cu=INR"
    },
    spent_today_inr=Decimal("500.00"),
    idempotency_key="idem-ord-0042",
    now=now,
)

assert decision.allowed is True
print(decision.sanitized_prompt)
```

---

## License

MIT License — see [LICENSE](LICENSE).
