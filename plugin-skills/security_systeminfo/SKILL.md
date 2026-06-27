---
name: security_systeminfo

description: >
  Collect general system information including hostname, kernel version,
  architecture, CPU, RAM, disk usage and uptime from a Linux host.
  Use this skill at the beginning of a security engagement to establish
  a baseline inventory of the target system, or whenever a system
  overview is requested.

---

# Purpose

This skill gathers general system information and presents it as a
structured inventory report. Its primary purpose is informational:
it provides the context necessary for other security skills to be
interpreted correctly.

The skill collects hostname, kernel version, operating system details,
CPU information, memory status, disk usage, system uptime and Linux
distribution details, and generates a standardized ClawBot Security Report.

It may generate findings when specific risk conditions are detected, such
as a kernel version that is critically outdated or disk partitions
approaching full capacity.

---

# Execution Workflow

Follow these steps:

1. Collect hostname via hostname.
2. Collect kernel and architecture via uname.
3. Collect CPU information via /proc/cpuinfo.
4. Collect memory information via free.
5. Collect disk usage via df.
6. Collect uptime via uptime.
7. Collect Linux distribution via /etc/os-release.
8. Analyze the collected information.
9. Generate a ClawBot Security Report.
10. Save the report as JSON.
11. Present a concise Markdown summary.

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
results/security_systeminfo.json
```

---

# Metadata

The metadata section should be especially complete for this skill.
Include at minimum:

- hostname
- kernel_version
- architecture
- os_name
- os_version
- os_id
- cpu_model
- cpu_count
- total_ram_mb
- available_ram_mb
- ram_usage_percent
- disk_partitions (list of mount point, total, used, usage percent)
- uptime_raw
- uptime_days (if parseable)

---

# Error Handling

If a command fails:

- Explain the reason.
- Do not invent results.
- Record the error in the metadata.
- Continue collecting other system information when possible.

A single command failure should not prevent the rest of the
inventory from being collected.

---

# Severity Guidelines

This skill is primarily informational. Findings should only be
generated when a clear risk condition is detected:

| Situation | Severity |
|-----------|----------|
| Disk partition >= 90% full | HIGH |
| Disk partition >= 75% full | MEDIUM |
| RAM usage >= 95% | MEDIUM |
| All information collected successfully | INFO |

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

For this skill the score primarily reflects resource health
(disk and memory pressure). Absent risk conditions the score
should be high (>= 90).

---

# Notes

Always prioritize accurate system information over assumptions.

This skill is typically the first to run in a ClawBot engagement.
Its metadata output is consumed by other skills and by the dashboard
to populate the host inventory.
