#!/usr/bin/env python3

import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

CURRENT_DIR = Path(__file__).resolve().parent
ROOT_DIR = CURRENT_DIR.parent

sys.path.append(str(ROOT_DIR))

from common.security_report import SecurityReport


OUTPUT_FILE = (
    CURRENT_DIR
    / "results"
    / "security_services.json"
)


# -----------------------------------------------------
# Known high-risk services: name → (severity, reason)
# -----------------------------------------------------

RISKY_SERVICES = {
    "telnet":    ("CRITICAL", "Transmits credentials in plaintext"),
    "telnetd":   ("CRITICAL", "Transmits credentials in plaintext"),
    "vsftpd":    ("HIGH",     "FTP transmits credentials in plaintext"),
    "proftpd":   ("HIGH",     "FTP transmits credentials in plaintext"),
    "ftpd":      ("HIGH",     "FTP transmits credentials in plaintext"),
    "pure-ftpd": ("HIGH",     "FTP transmits credentials in plaintext"),
    "apache2":   ("MEDIUM",   "Unencrypted HTTP server may be exposed"),
    "httpd":     ("MEDIUM",   "Unencrypted HTTP server may be exposed"),
    "nginx":     ("LOW",      "Web server; verify TLS configuration"),
    "ssh":       ("LOW",      "Remote access service; verify access controls"),
    "sshd":      ("LOW",      "Remote access service; verify access controls"),
}


# -----------------------------------------------------


def run_command(command):

    result = subprocess.run(
        command,
        shell=True,
        capture_output=True,
        text=True
    )

    return (
        result.returncode,
        result.stdout.strip(),
        result.stderr.strip()
    )


# -----------------------------------------------------


def command_exists(command):

    code, _, _ = run_command(f"command -v {command}")

    return code == 0


# -----------------------------------------------------


def list_active_services():

    code, stdout, stderr = run_command(
        "systemctl list-units --type=service "
        "--state=active --no-pager --no-legend"
    )

    if code != 0:
        return None, stderr

    services = []

    for line in stdout.splitlines():

        parts = line.split()

        if not parts:
            continue

        # format: UNIT LOAD ACTIVE SUB DESCRIPTION...
        unit_name = parts[0].replace(".service", "")

        services.append(unit_name)

    return services, None


# -----------------------------------------------------


def list_failed_services():

    code, stdout, stderr = run_command(
        "systemctl list-units --type=service "
        "--state=failed --no-pager --no-legend"
    )

    if code != 0:
        return [], stderr

    services = []

    for line in stdout.splitlines():

        parts = line.split()

        if not parts:
            continue

        unit_name = parts[0].replace(".service", "")

        services.append(unit_name)

    return services, None


# -----------------------------------------------------


def detect_risky_services(active_services):

    detected = {}

    for service in active_services:

        # match both exact name and base name (e.g. ssh vs sshd)
        key = service.lower()

        if key in RISKY_SERVICES:
            detected[service] = RISKY_SERVICES[key]
            continue

        # partial match for versioned names (e.g. apache2@)
        for known, meta in RISKY_SERVICES.items():
            if key.startswith(known):
                detected[service] = meta
                break

    return detected


# -----------------------------------------------------


def analyze_services(report, active_services, failed_services, risky):

    # ---- metadata ----

    report.set_metadata("last_check",              datetime.utcnow().isoformat() + "Z")
    report.set_metadata("total_active_services",   len(active_services))
    report.set_metadata("total_failed_services",   len(failed_services))
    report.set_metadata("risky_services_detected", list(risky.keys()))

    # ---- score tracking ----

    score = 100

    finding_index = 1

    # --------------------------------------------------
    # Failed services
    # --------------------------------------------------

    if failed_services:

        score -= 15

        report.add_finding(

            finding_id="SVC-001",

            severity="HIGH",

            title="Failed systemd services detected",

            description=(
                f"{len(failed_services)} service(s) are in a failed state. "
                "Failed services may indicate application crashes, "
                "configuration errors or security incidents."
            ),

            resource="systemd",

            status="OPEN",

            details={
                "failed_units": failed_services
            }

        )

        report.add_recommendation(

            priority="HIGH",

            title="Investigate failed services",

            description=(
                "Run 'systemctl status <unit>' and 'journalctl -u <unit>' "
                "for each failed service to identify the root cause "
                "and restore or disable the unit as appropriate."
            )

        )

        finding_index += 1

    # --------------------------------------------------
    # Risky services
    # --------------------------------------------------

    severity_penalty = {
        "CRITICAL": 35,
        "HIGH":     20,
        "MEDIUM":   10,
        "LOW":       5,
    }

    for service, (severity, reason) in risky.items():

        score -= severity_penalty.get(severity, 5)

        fid = f"SVC-{finding_index:03d}"

        finding_index += 1

        report.add_finding(

            finding_id=fid,

            severity=severity,

            title=f"Potentially insecure service active: {service}",

            description=(
                f"The service '{service}' is currently running. "
                f"{reason}."
            ),

            resource=service,

            status="OPEN",

            details={
                "service": service,
                "reason":  reason,
            }

        )

        report.add_recommendation(

            priority=severity,

            title=f"Review or disable {service}",

            description=(
                f"Verify whether '{service}' is required. "
                "If not, disable it with: "
                f"sudo systemctl disable --now {service}"
            )

        )

    # --------------------------------------------------
    # Healthy finding when no risky services found
    # --------------------------------------------------

    if not risky:

        report.add_finding(

            finding_id="SVC-002",

            severity="INFO",

            title="No high-risk services detected",

            description=(
                "None of the known high-risk services (Telnet, FTP, "
                "unencrypted HTTP) were found among the active services."
            ),

            resource="systemd",

            status="CLOSED"

        )

    # --------------------------------------------------
    # Final score and status
    # --------------------------------------------------

    score = max(0, score)

    report.set_score(score)

    if score >= 80:
        report.set_status("healthy")

    elif score >= 50:
        report.set_status("warning")

    else:
        report.set_status("critical")


# -----------------------------------------------------


def main():

    start = time.perf_counter()

    report = SecurityReport(

        skill_id="security_services",

        skill_name="Service Security Analyzer",

        category="system"

    )

    try:

        if not command_exists("systemctl"):

            report.set_status("error")

            report.set_score(0)

            report.set_metadata("last_check",       datetime.utcnow().isoformat() + "Z")
            report.set_metadata("execution_error",  "systemctl not found; systemd is required")

            report.add_finding(

                finding_id="SVC-ERR",

                severity="HIGH",

                title="systemctl not available",

                description=(
                    "This skill requires systemd. "
                    "systemctl was not found on this system."
                ),

                resource="systemd",

                status="UNKNOWN"

            )

        else:

            active_services, err_active = list_active_services()

            if active_services is None:

                report.set_status("error")

                report.set_score(0)

                report.set_metadata("last_check",      datetime.utcnow().isoformat() + "Z")
                report.set_metadata("execution_error", err_active)

                report.add_finding(

                    finding_id="SVC-ERR",

                    severity="HIGH",

                    title="Unable to list active services",

                    description=(
                        f"systemctl returned an error: {err_active}"
                    ),

                    resource="systemd",

                    status="UNKNOWN"

                )

            else:

                failed_services, _ = list_failed_services()

                risky = detect_risky_services(active_services)

                analyze_services(
                    report,
                    active_services,
                    failed_services,
                    risky
                )

        duration = int(
            (time.perf_counter() - start) * 1000
        )

        report.set_duration(duration)

        report.save(str(OUTPUT_FILE))

        print(report.to_json())

    except Exception as e:

        report.set_status("error")

        report.set_score(0)

        report.set_metadata("last_check",      datetime.utcnow().isoformat() + "Z")
        report.set_metadata("execution_error", str(e))

        report.add_finding(

            finding_id="SVC-ERR",

            severity="HIGH",

            title="Skill execution failed",

            description=str(e),

            resource="Services",

            status="UNKNOWN"

        )

        duration = int(
            (time.perf_counter() - start) * 1000
        )

        report.set_duration(duration)

        report.save(str(OUTPUT_FILE))

        print(report.to_json())


# -----------------------------------------------------


if __name__ == "__main__":

    main()
