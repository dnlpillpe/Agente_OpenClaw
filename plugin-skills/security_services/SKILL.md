---
name: security_services

description: >
  Analyze running and failed systemd services on a Linux host.
  Use this skill whenever a service security audit is requested,
  when checking for unnecessary or insecure services such as FTP,
  Telnet or unauthenticated HTTP, or when verifying the overall
  service posture of the system.

---

# Purpose

This skill evaluates the active and failed services managed by systemd
and identifies potentially insecure, unnecessary or unexpected services
that could increase the attack surface of the host.

The skill enumerates all active services, checks for known high-risk
services (FTP, Telnet, Apache, Nginx, SSH), identifies failed units,
and generates a standardized ClawBot Security Report.

---

# Execution Workflow

Follow these steps:

1. List all active services via systemctl.
2. List all failed services via systemctl.
3. Check for the presence of known high-risk services.
4. Analyze the collected information.
5. Generate a ClawBot Security Report.
6. Save the report as JSON.
7. Present a concise Markdown summary.

---

# Output Requirements

The generated report MUST follow the ClawBot Security Report v1 format.

The report must include:

- Summary
- Findings
- Recommendations
- Metadata

Save the generated report as:

```
results/security_services.json
```

---

# Service Risk Classification

Services are classified by known risk level:

| Service | Risk | Reason |
|---------|------|--------|
| telnet | CRITICAL | Transmits credentials in plaintext |
| vsftpd / proftpd / ftpd | HIGH | FTP transmits credentials in plaintext |
| apache2 / httpd | MEDIUM | Unencrypted HTTP exposure |
| nginx | LOW | Often used legitimately; review configuration |
| ssh / sshd | LOW | Expected on servers; verify access controls |

---

# Metadata

Whenever possible include:

- Total active services
- Total failed services
- List of detected high-risk services
- Raw systemctl output (truncated)

---

# Error Handling

If a command fails:

- Explain the reason.
- Do not invent results.
- Record the error in the metadata.
- Continue evaluating other checks when possible.

---

# Severity Guidelines

Typical severity mapping:

| Situation | Severity |
|-----------|----------|
| Telnet service running | CRITICAL |
| FTP service running | HIGH |
| Failed systemd units detected | HIGH |
| Unencrypted HTTP server running | MEDIUM |
| SSH service running | LOW |
| Web proxy or caching service | LOW |

---

# Status Values

Use one of the following values:

- OPEN
- CLOSED
- WARNING
- UNKNOWN

---

# Security Score

Range:

- 0 = Very insecure
- 100 = Excellent security posture

The score should penalize CRITICAL and HIGH services proportionally.
Failed units should also reduce the score.

---

# Notes

Always prioritize accurate system information over assumptions.

The presence of a service is not always a vulnerability; context
and configuration must be considered when generating recommendations.
