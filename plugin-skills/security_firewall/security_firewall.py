#!/usr/bin/env python3

import subprocess
import sys
import time
from pathlib import Path

CURRENT_DIR = Path(__file__).resolve().parent
ROOT_DIR = CURRENT_DIR.parent

sys.path.append(str(ROOT_DIR))

from common.security_report import SecurityReport


OUTPUT_FILE = (
    CURRENT_DIR
    / "results"
    / "security_firewall.json"
)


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


def detect_firewall():

    # -------------------------------
    # UFW
    # -------------------------------

    if command_exists("ufw"):

        code, stdout, stderr = run_command("ufw status verbose")

        if code == 0:

            status = (
                "active"
                if "Status: active" in stdout
                else "inactive"
            )

            return {

                "technology": "ufw",

                "installed": True,

                "status": status,

                "permission": False,

                "raw_output": stdout

            }

        if (
            "permission" in stderr.lower()
            or "root" in stderr.lower()
        ):

            return {

                "technology": "ufw",

                "installed": True,

                "status": "unknown",

                "permission": True,

                "raw_output": stderr

            }

    # -------------------------------
    # nftables
    # -------------------------------

    if command_exists("nft"):

        code, stdout, stderr = run_command("nft list ruleset")

        if code == 0:

            status = (
                "active"
                if stdout.strip()
                else "inactive"
            )

            return {

                "technology": "nftables",

                "installed": True,

                "status": status,

                "permission": False,

                "raw_output": stdout

            }

        if (
            "permission" in stderr.lower()
            or "operation not permitted" in stderr.lower()
        ):

            return {

                "technology": "nftables",

                "installed": True,

                "status": "unknown",

                "permission": True,

                "raw_output": stderr

            }

    # -------------------------------
    # iptables
    # -------------------------------

    if command_exists("iptables"):

        code, stdout, stderr = run_command("iptables -L -n")

        if code == 0:

            return {

                "technology": "iptables",

                "installed": True,

                "status": "active",

                "permission": False,

                "raw_output": stdout

            }

        if (
            "permission" in stderr.lower()
            or "operation not permitted" in stderr.lower()
        ):

            return {

                "technology": "iptables",

                "installed": True,

                "status": "unknown",

                "permission": True,

                "raw_output": stderr

            }

    # -------------------------------
    # No firewall installed
    # -------------------------------

    return {

        "technology": None,

        "installed": False,

        "status": "not_installed",

        "permission": False,

        "raw_output": ""

    }


# -----------------------------------------------------


def count_rules(raw_output):

    if not raw_output:

        return 0

    count = 0

    for line in raw_output.splitlines():

        line = line.strip()

        if (
            line
            and not line.startswith("Status")
            and not line.startswith("To")
            and not line.startswith("Chain")
            and not line.startswith("table")
        ):
            count += 1

    return count


# -----------------------------------------------------


def analyze_firewall(report, firewall):

    technology = firewall["technology"]

    status = firewall["status"]

    permission = firewall["permission"]

    raw_output = firewall["raw_output"]

    report.set_metadata(
        "firewall",
        technology
    )

    report.set_metadata(
        "status",
        status
    )

    report.set_metadata(
        "requires_root",
        permission
    )

    report.set_metadata(
        "confidence",
        "LOW" if permission else "HIGH"
    )

    report.set_metadata(
        "rule_count",
        count_rules(raw_output)
    )

        # --------------------------------------------------

    if not firewall["installed"]:

        report.set_status("warning")

        report.set_score(30)

        report.add_finding(

            finding_id="FW-000",

            severity="HIGH",

            title="No supported firewall detected",

            description=(
                "No supported firewall (UFW, nftables or iptables) "
                "was found on this system."
            ),

            resource="System",

            status="OPEN"

        )

        report.add_recommendation(

            priority="HIGH",

            title="Install a firewall",

            description=(
                "Install and configure UFW or nftables to protect "
                "the system from unwanted inbound connections."
            )

        )

        return

    # --------------------------------------------------

    if permission:

        report.set_status("unknown")

        report.set_score(60)

        report.add_finding(

            finding_id="FW-001",

            severity="MEDIUM",

            title="Firewall status could not be verified",

            description=(
                "The firewall appears to be installed, "
                "but its configuration could not be read "
                "because administrator privileges are required."
            ),

            resource=technology,

            status="UNKNOWN",

            details={

                "requires_root": True

            }

        )

        report.add_recommendation(

            priority="MEDIUM",

            title="Run with elevated privileges",

            description=(
                "Execute this skill using sudo to obtain "
                "the complete firewall configuration."
            )

        )

        return

    # --------------------------------------------------

    if status == "active":

        score = 95

        if count_rules(raw_output) == 0:

            score = 80

        report.set_status("healthy")

        report.set_score(score)

        report.add_finding(

            finding_id="FW-002",

            severity="INFO",

            title="Firewall enabled",

            description=f"{technology} is active.",

            resource=technology,

            status="CLOSED",

            details={

                "rule_count": count_rules(raw_output)

            }

        )

        report.add_recommendation(

            priority="LOW",

            title="Review firewall rules periodically",

            description=(
                "Verify that only the required services are "
                "allowed through the firewall."
            )

        )

        return

    # --------------------------------------------------

    if status == "inactive":

        report.set_status("warning")

        report.set_score(45)

        report.add_finding(

            finding_id="FW-003",

            severity="HIGH",

            title="Firewall disabled",

            description=f"{technology} is installed but not enabled.",

            resource=technology,

            status="OPEN"

        )

        report.add_recommendation(

            priority="HIGH",

            title="Enable the firewall",

            description=(
                "Enable the firewall after validating "
                "the required inbound rules."
            )

        )

        return


# -----------------------------------------------------


def main():

    start = time.perf_counter()

    report = SecurityReport(

        skill_id="security_firewall",

        skill_name="Firewall Configuration Analyzer",

        category="network"

    )

    try:

        firewall = detect_firewall()

        analyze_firewall(

            report,

            firewall

        )

        duration = int(

            (time.perf_counter() - start) * 1000

        )

        report.set_duration(

            duration

        )

        report.save(

            str(OUTPUT_FILE)

        )

        print(

            report.to_json()

        )

    except Exception as e:

        report.set_status(

            "error"

        )

        report.set_score(

            0

        )

        report.set_metadata(

            "execution_error",

            str(e)

        )

        report.add_finding(

            finding_id="FW-ERR",

            severity="HIGH",

            title="Skill execution failed",

            description=str(e),

            resource="Firewall",

            status="UNKNOWN"

        )

        duration = int(

            (time.perf_counter() - start) * 1000

        )

        report.set_duration(

            duration

        )

        report.save(

            str(OUTPUT_FILE)

        )

        print(

            report.to_json()

        )


# -----------------------------------------------------


if __name__ == "__main__":

    main()