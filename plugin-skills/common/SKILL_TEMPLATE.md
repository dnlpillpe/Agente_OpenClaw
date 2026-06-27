---
name: <skill-id>

description: >
  <One or two sentences explaining when this skill should be used.
  The description should clearly indicate the situations in which the
  AI agent must activate this skill.>

---

# Purpose

Explain the objective of this skill.

Describe what security aspect it analyzes and what value it provides.

---

# Execution Workflow

Follow these steps:

1. Execute the required system commands.
2. Validate that the command completed successfully.
3. Parse the command output.
4. Analyze the collected information.
5. Generate a security report.
6. Save the report as JSON using the shared SecurityReport class.
7. Present a concise Markdown summary to the user.

---

# Output Requirements

The generated report MUST follow the ClawBot Security Report v1 format.

The report must include:

- Summary
- Findings
- Recommendations
- Metadata

Save the JSON report in:

results/<skill-id>.json

---

# Error Handling

If a required command fails:

- Explain the reason.
- Do not invent results.
- Record the execution error in the report metadata.
- Return a clear message to the user.

---

# Notes

Severity levels:

- CRITICAL
- HIGH
- MEDIUM
- LOW
- INFO

Status values:

- OPEN
- CLOSED
- WARNING
- UNKNOWN

Security score:

0–100

Always prioritize accurate information over assumptions.