---
name: security_ports

description: >
  Analyze listening TCP and UDP ports on the local machine.
  Use this skill whenever the user requests a security audit,
  wants to inspect exposed services, open ports,
  network listeners or verify the attack surface.

---

# Purpose

This skill performs a local network exposure assessment.

It identifies listening services, distinguishes between
localhost-only services and externally exposed services,
evaluates common security risks (such as SSH exposed to all
interfaces), and generates a standardized JSON report
compatible with the ClawBot Dashboard.

---

# Execution Workflow

Follow these steps exactly:

1. Execute:

```bash
ss -tulpn
```
2. Collect every listening TCP and UDP service.
3. Identify:
    Port
    Protocol
    Bind address
    Associated process
4. Evaluate each service:
    Localhost only
    Exposed to the network
    Potential security impact
5. Execute:
    python3 security_ports.py
6. Save the generated report in:
    results/security_ports.json
7. Present a concise Markdown summary to the user including:
    Security score
    Number of listening services
    Number of exposed services
    Number of localhost-only services
    High severity findings (if any)


Output Requirements

The generated report MUST follow the ClawBot Security Report v1 JSON format.

The report must include:

    Summary
    Findings
    Recommendations
    Metadata
    Error Handling

If any command fails:

    Explain the failure.
    Do not fabricate results.
    Record the error inside the report metadata.
    Save the JSON report if possible.

Severity Levels
    CRITICAL
    HIGH
    MEDIUM
    LOW
    INFO

Status Values
    OPEN
    CLOSED
    WARNING
    UNKNOWN

Security Score

0–100

Subtract points for unnecessary exposed services.

Always prioritize factual system information over assumptions.