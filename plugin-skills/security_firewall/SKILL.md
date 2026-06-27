---
name: security_firewall

description: >
  Analyze the Linux firewall configuration (UFW, nftables or iptables).
  Use this skill whenever a firewall security audit is requested,
  when verifying whether a firewall is enabled, or when assessing
  firewall rules and default protection status.

---

# Purpose

This skill evaluates the host firewall configuration and determines
whether the operating system is protected by a supported firewall.

The skill detects UFW, nftables or iptables, evaluates whether the
firewall is active, collects configuration information when possible,
and generates a standardized ClawBot Security Report.

If the skill is executed without sufficient privileges, it reports that
the firewall status cannot be verified instead of assuming that no
firewall exists.

---

# Execution Workflow

Follow these steps:

1. Detect the firewall technology installed on the system.
2. Determine whether administrative privileges are required.
3. If permissions allow:
   - Detect firewall status.
   - Collect firewall rules.
   - Determine whether protection is enabled.
4. If permissions are insufficient:
   - Report the firewall status as UNKNOWN.
   - Record the execution limitation.
5. Analyze the collected information.
6. Generate a ClawBot Security Report.
7. Save the report as JSON.
8. Present a concise Markdown summary.

---

# Detection Priority

Inspect supported firewalls in the following order:

1. UFW
2. nftables
3. iptables

If multiple firewall technologies are installed, report the first active
firewall detected.

---

# Privilege Requirements

For accurate results this skill should preferably be executed using:

```bash
sudo python security_firewall.py
```

Without elevated privileges, some firewall commands may return
"Permission denied".

In that case, the skill MUST report the firewall status as UNKNOWN
instead of incorrectly concluding that no firewall is installed.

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
results/security_firewall.json
```

---

# Metadata

Whenever possible include:

- Firewall technology
- Firewall status
- Active/inactive state
- Number of configured rules
- Default policies
- IPv6 support (if available)
- Permission status
- Raw command output (optional)

---

# Error Handling

If a command fails:

- Explain the reason.
- Do not fabricate results.
- Record the error in the metadata.
- Continue evaluating other supported firewall technologies when possible.

Permission errors should NOT be treated as "firewall not installed".

---

# Severity Guidelines

Typical severity mapping:

| Situation | Severity |
|-----------|----------|
| Firewall active | INFO |
| Firewall installed but disabled | HIGH |
| No supported firewall installed | HIGH |
| Permission denied | MEDIUM |
| Execution failure | HIGH |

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

The score should reflect the detected firewall configuration rather than
command execution failures.

---

# Notes

Always prioritize accurate system information over assumptions.

If elevated privileges are unavailable, clearly indicate that the audit
is incomplete instead of reporting false negatives.