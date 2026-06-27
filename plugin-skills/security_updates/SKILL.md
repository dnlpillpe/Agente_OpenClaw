---
name: security_updates

description: >
  Analyze pending operating system updates on Linux systems.
  Use this skill whenever the user asks whether the system is up to date,
  requests a security maintenance audit, or wants to identify pending
  software updates.
---

# Purpose

This skill evaluates the operating system update status.

It identifies pending package updates, estimates the security impact,
and generates a standardized ClawBot Security Report.

---

# Execution Workflow

Follow these steps:

1. Refresh package metadata.
2. Detect pending package upgrades.
3. Count pending updates.
4. Evaluate security impact.
5. Generate a ClawBot Security Report.
6. Save the report as JSON.
7. Present a concise Markdown summary.

---

# Output Requirements

The generated report MUST follow the ClawBot Security Report v1 format.

Save the report as:

results/security_updates.json

---

# Error Handling

If package information cannot be retrieved:

- Explain the error.
- Record it inside metadata.
- Do not fabricate results.

---

# Notes

Severity levels:

- CRITICAL
- HIGH
- MEDIUM
- LOW
- INFO

0

INFO
1-10

LOW
11-30

MEDIUM
31-60

HIGH
60+

CRITICAL

Security score:

0–100

if updates == 0:
    score = 100
elif updates <= 5:
    score = 95
elif updates <= 15:
    score = 85
elif updates <= 30:
    score = 70
elif updates <= 50:
    score = 55
else:
    score = 40