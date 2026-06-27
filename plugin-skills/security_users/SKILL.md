---
name: security_users

description: >
  Analyze local user accounts, sudo group membership, UID 0 accounts,
  locked accounts and password status on a Linux system.
  Use this skill whenever a user account security audit is requested,
  when verifying privilege escalation risks, or when assessing
  the overall user management posture of the host.

---

# Purpose

This skill evaluates the local user account configuration of the host
and identifies potential privilege escalation risks, misconfigured
accounts and unsafe password policies.

The skill inspects /etc/passwd for all accounts, identifies accounts
with UID 0, enumerates members of the sudo group, attempts to retrieve
password status for each account, and generates a standardized
ClawBot Security Report.

If the skill is executed without sufficient privileges, it reports
limited results and clearly indicates which checks were incomplete
instead of assuming a healthy state.

---

# Execution Workflow

Follow these steps:

1. Read /etc/passwd to enumerate all local user accounts.
2. Identify accounts with UID 0 (root-equivalent).
3. Enumerate members of the sudo group via getent.
4. Attempt to retrieve password status via passwd -S for each account.
5. Identify locked accounts (L status) and accounts without a
   password (NP status).
6. Analyze the collected information.
7. Generate a ClawBot Security Report.
8. Save the report as JSON.
9. Present a concise Markdown summary.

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
results/security_users.json
```

---

# Privilege Requirements

For accurate results this skill should preferably be executed using:

```bash
sudo python security_users.py
```

Without elevated privileges, password status checks (passwd -S) may
return "Permission denied" for accounts other than the current user.

In that case, the skill MUST report those checks as UNKNOWN instead
of assuming all accounts have valid passwords.

---

# Metadata

Whenever possible include:

- Total number of accounts
- Number of system accounts (UID < 1000)
- Number of regular user accounts (UID >= 1000)
- Number of UID 0 accounts
- Number of sudo group members
- Number of locked accounts
- Number of accounts without a password
- Permission status for passwd -S checks

---

# Error Handling

If a command fails:

- Explain the reason.
- Do not invent results.
- Record the error in the metadata.
- Continue evaluating other checks when possible.

Permission errors on passwd -S should NOT be treated as "no password set".

---

# Severity Guidelines

Typical severity mapping:

| Situation | Severity |
|-----------|----------|
| Single UID 0 account (root) | INFO |
| Multiple UID 0 accounts | CRITICAL |
| Excessive sudo members (> 3) | HIGH |
| Account without password | CRITICAL |
| Account locked | LOW |
| Permission denied on passwd -S | MEDIUM |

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

The score should reflect the actual user account risk posture.
Accounts without passwords or extra UID 0 accounts must significantly
reduce the score.

---

# Notes

Always prioritize accurate system information over assumptions.

If elevated privileges are unavailable, clearly indicate that the audit
is incomplete instead of reporting false negatives.
