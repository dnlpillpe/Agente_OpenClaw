#!/usr/bin/env python3

import subprocess
import time
from pathlib import Path

from common.security_report import SecurityReport


OUTPUT_FILE = Path(__file__).parent / "results" / "security_ports.json"


def run_command(command):
    result = subprocess.run(
        command,
        shell=True,
        capture_output=True,
        text=True
    )

    return result.returncode, result.stdout, result.stderr


def parse_ss_output(output):

    listeners = []

    for line in output.splitlines():

        if line.startswith("Netid"):
            continue

        parts = line.split()

        if len(parts) < 6:
            continue

        protocol = parts[0]

        local = parts[4]

        process = "Unknown"

        if len(parts) >= 7:
            process = " ".join(parts[6:])

        if ":" not in local:
            continue

        address, port = local.rsplit(":", 1)

        listeners.append({
            "protocol": protocol.upper(),
            "address": address,
            "port": port,
            "process": process
        })

    return listeners


def main():

    start = time.time()

    report = SecurityReport(
        skill_id="security_ports",
        skill_name="Security Ports Analyzer",
        category="network"
    )

    code, stdout, stderr = run_command("ss -tulpn")

    if code != 0:

        report.set_status("error")

        report.set_metadata("error", stderr)

        report.save(str(OUTPUT_FILE))

        print("Failed to execute ss command.")

        return

    listeners = parse_ss_output(stdout)

    report.set_metadata(
        "listening_services",
        listeners
    )

    score = 100

    localhost_services = 0

    exposed_services = 0

    ssh_exposed = False

    for service in listeners:

        address = service["address"]

        port = service["port"]

        process = service["process"]

        if address.startswith("127.") or address == "::1":

            localhost_services += 1

            report.add_finding(
                finding_id=f"LOCAL-{port}",
                severity="INFO",
                title="Local-only service",
                description=f"Port {port} is accessible only from localhost.",
                resource=f"{port}/{service['protocol']}",
                status="CLOSED",
                details=service
            )

            continue

        exposed_services += 1

        severity = "LOW"

        title = "Listening service"

        description = f"Port {port} is listening on a network interface."

        if port == "22":

            severity = "HIGH"

            title = "SSH exposed"

            description = (
                "SSH is listening on all interfaces."
            )

            ssh_exposed = True

            score -= 20

        else:

            score -= 5

        report.add_finding(
            finding_id=f"PORT-{port}",
            severity=severity,
            title=title,
            description=description,
            resource=f"{port}/{service['protocol']}",
            status="OPEN",
            details=service
        )

    if ssh_exposed:

        report.add_recommendation(
            priority="HIGH",
            title="Restrict SSH access",
            description=(
                "Use key-based authentication, disable password login "
                "and restrict allowed source IP addresses."
            )
        )

    if exposed_services > 0:

        report.add_recommendation(
            priority="MEDIUM",
            title="Review exposed services",
            description=(
                "Verify that every network-facing service is required."
            )
        )

    report.set_metadata(
        "localhost_services",
        localhost_services
    )

    report.set_metadata(
        "network_services",
        exposed_services
    )

    report.set_score(score)

    report.set_duration(
        int((time.time() - start) * 1000)
    )

    report.save(str(OUTPUT_FILE))

    print()
    print("Security Ports Analysis Complete")
    print("--------------------------------")
    print(f"Security Score : {score}/100")
    print(f"Services Found : {len(listeners)}")
    print(f"JSON Report    : {OUTPUT_FILE}")
    print()


if __name__ == "__main__":
    main()