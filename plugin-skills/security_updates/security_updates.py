#!/usr/bin/env python3

import subprocess
import time
import sys
from pathlib import Path
from datetime import datetime

CURRENT_DIR = Path(__file__).resolve().parent
ROOT_DIR = CURRENT_DIR.parent

sys.path.insert(0, str(ROOT_DIR))

from common.security_report import SecurityReport


# -----------------------------------------------------

def get_upgradable_packages():

    result = subprocess.run(
        ["apt", "list", "--upgradable"],
        capture_output=True,
        text=True,
        timeout=30
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip())

    packages = []

    for line in result.stdout.splitlines():

        if line.startswith("Listing..."):
            continue

        if not line.strip():
            continue

        package = line.split("/")[0].strip()

        if package:
            packages.append(package)

    return packages


# -----------------------------------------------------

def calculate_score(update_count):

    if update_count == 0:
        return 100

    elif update_count <= 5:
        return 95

    elif update_count <= 15:
        return 85

    elif update_count <= 30:
        return 70

    elif update_count <= 50:
        return 55

    return 40


# -----------------------------------------------------

def determine_severity(update_count):

    if update_count == 0:
        return "INFO"

    elif update_count <= 10:
        return "LOW"

    elif update_count <= 30:
        return "MEDIUM"

    elif update_count <= 60:
        return "HIGH"

    return "CRITICAL"


# -----------------------------------------------------

def determine_status(update_count):

    if update_count == 0:
        return "healthy"

    elif update_count <= 30:
        return "warning"

    return "critical"


# -----------------------------------------------------

def main():

    start = time.perf_counter()

    report = SecurityReport(

        skill_id="security_updates",

        skill_name="Security Updates Analyzer",

        category="system"

    )

    try:

        packages = get_upgradable_packages()

        update_count = len(packages)

        report.set_metadata(
            "package_manager",
            "APT"
        )

        report.set_metadata(
            "last_check",
            datetime.utcnow().isoformat() + "Z"
        )

        report.set_metadata(
            "pending_updates",
            update_count
        )

        report.set_metadata(
            "packages",
            packages
        )

        report.set_score(
            calculate_score(update_count)
        )

        report.set_status(
            determine_status(update_count)
        )

        if update_count == 0:

            report.add_finding(

                finding_id="UPD-000",

                severity="INFO",

                title="System up to date",

                description="No pending package updates were found.",

                resource="APT",

                status="CLOSED",

                details={

                    "pending_updates": 0

                }

            )

        else:

            severity = determine_severity(update_count)

            report.add_finding(

                finding_id="UPD-001",

                severity=severity,

                title="Pending package updates",

                description=f"{update_count} package(s) require upgrading.",

                resource="APT",

                status="OPEN",

                details={

                    "pending_updates": update_count,

                    "packages": packages

                }

            )

            report.add_recommendation(

                priority="HIGH",

                title="Install pending updates",

                description="Run 'sudo apt update && sudo apt full-upgrade' to reduce exposure to known vulnerabilities."

            )

            if update_count > 30:

                report.add_recommendation(

                    priority="MEDIUM",

                    title="Review update frequency",

                    description="Large numbers of pending updates may indicate the system is not being maintained regularly."

                )

        duration = int((time.perf_counter() - start) * 1000)

        report.set_duration(duration)

        output_file = CURRENT_DIR / "results" / "security_updates.json"

        report.save(str(output_file))

        print(report.to_json())

    except Exception as e:

        report.set_status("error")

        report.set_score(0)

        report.set_metadata(
            "execution_error",
            str(e)
        )

        report.add_finding(

            finding_id="UPD-ERR",

            severity="HIGH",

            title="Skill execution failed",

            description=str(e),

            resource="APT",

            status="UNKNOWN"

        )

        report.add_recommendation(

            priority="HIGH",

            title="Verify APT configuration",

            description="Check whether APT is correctly installed and that package repositories are reachable."

        )

        duration = int((time.perf_counter() - start) * 1000)

        report.set_duration(duration)

        output_file = CURRENT_DIR / "results" / "security_updates.json"

        report.save(str(output_file))

        print(report.to_json())


# -----------------------------------------------------

if __name__ == "__main__":
    main()