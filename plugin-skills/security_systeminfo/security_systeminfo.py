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
    / "security_systeminfo.json"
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


def get_hostname():

    code, stdout, _ = run_command("hostname")

    return stdout if code == 0 else "unknown"


# -----------------------------------------------------


def get_uname():

    code, stdout, _ = run_command("uname -srmo")

    if code != 0:
        return {}

    parts = stdout.split()

    return {
        "kernel":       parts[1] if len(parts) > 1 else "unknown",
        "os_name":      parts[0] if len(parts) > 0 else "unknown",
        "machine":      parts[2] if len(parts) > 2 else "unknown",
        "architecture": parts[3] if len(parts) > 3 else "unknown",
        "raw":          stdout,
    }


# -----------------------------------------------------


def get_cpu_info():

    code, stdout, _ = run_command("cat /proc/cpuinfo")

    if code != 0:
        return {"model": "unknown", "count": 0}

    model = "unknown"

    count = 0

    for line in stdout.splitlines():

        if line.startswith("model name"):
            model = line.split(":", 1)[-1].strip()

        if line.startswith("processor"):
            count += 1

    return {"model": model, "count": count}


# -----------------------------------------------------


def get_memory():

    code, stdout, _ = run_command("free -m")

    if code != 0:
        return {}

    for line in stdout.splitlines():

        if line.lower().startswith("mem:"):

            parts = line.split()

            if len(parts) < 3:
                break

            total     = int(parts[1])
            used      = int(parts[2])
            available = int(parts[6]) if len(parts) > 6 else total - used

            usage_pct = round((used / total) * 100, 1) if total else 0

            return {
                "total_mb":     total,
                "used_mb":      used,
                "available_mb": available,
                "usage_pct":    usage_pct,
            }

    return {}


# -----------------------------------------------------


def get_disk_usage():

    code, stdout, _ = run_command(
        "df -m --output=target,size,used,pcent"
    )

    if code != 0:
        # fallback: plain df -m
        code, stdout, _ = run_command("df -m")

    if code != 0:
        return []

    partitions = []

    for line in stdout.splitlines()[1:]:

        parts = line.split()

        if len(parts) < 4:
            continue

        pct_str = parts[-1].replace("%", "")

        if not pct_str.isdigit():
            continue

        partitions.append({
            "mount":     parts[0],
            "total_mb":  int(parts[1]) if parts[1].isdigit() else 0,
            "used_mb":   int(parts[2]) if parts[2].isdigit() else 0,
            "usage_pct": int(pct_str),
        })

    return partitions


# -----------------------------------------------------


def get_uptime():

    code, stdout, _ = run_command("uptime -p")

    if code == 0:
        return stdout

    # fallback if -p not supported
    code, stdout, _ = run_command("uptime")

    return stdout if code == 0 else "unknown"


# -----------------------------------------------------


def get_os_release():

    code, stdout, _ = run_command("cat /etc/os-release")

    if code != 0:
        return {}

    info = {}

    for line in stdout.splitlines():

        line = line.strip()

        if "=" not in line:
            continue

        key, _, value = line.partition("=")

        info[key.strip()] = value.strip().strip('"')

    return info


# -----------------------------------------------------


def analyze_systeminfo(report, sysinfo):

    hostname   = sysinfo["hostname"]
    uname      = sysinfo["uname"]
    cpu        = sysinfo["cpu"]
    memory     = sysinfo["memory"]
    disk       = sysinfo["disk"]
    uptime     = sysinfo["uptime"]
    os_release = sysinfo["os_release"]

    # ---- metadata ----

    report.set_metadata("last_check",       datetime.utcnow().isoformat() + "Z")
    report.set_metadata("hostname",         hostname)
    report.set_metadata("kernel_version",   uname.get("kernel",       "unknown"))
    report.set_metadata("architecture",     uname.get("architecture", "unknown"))
    report.set_metadata("os_name",          os_release.get("NAME",    "unknown"))
    report.set_metadata("os_version",       os_release.get("VERSION", "unknown"))
    report.set_metadata("os_id",            os_release.get("ID",      "unknown"))
    report.set_metadata("cpu_model",        cpu.get("model", "unknown"))
    report.set_metadata("cpu_count",        cpu.get("count", 0))

    if memory:
        report.set_metadata("total_ram_mb",      memory.get("total_mb",     0))
        report.set_metadata("available_ram_mb",  memory.get("available_mb", 0))
        report.set_metadata("ram_usage_percent", memory.get("usage_pct",    0))

    report.set_metadata("disk_partitions", disk)
    report.set_metadata("uptime_raw",      uptime)

    # ---- score tracking ----

    score = 100

    finding_index = 1

    # --------------------------------------------------
    # Disk usage checks
    # --------------------------------------------------

    for partition in disk:

        pct   = partition["usage_pct"]
        mount = partition["mount"]

        if pct >= 90:

            score -= 20

            fid = f"SYS-{finding_index:03d}"

            finding_index += 1

            report.add_finding(

                finding_id=fid,

                severity="HIGH",

                title=f"Disk partition critically full: {mount}",

                description=(
                    f"The partition mounted at '{mount}' is "
                    f"{pct}% full. Critically low disk space can "
                    "cause service failures and prevent security "
                    "logs from being written."
                ),

                resource=mount,

                status="OPEN",

                details={
                    "mount":     mount,
                    "total_mb":  partition["total_mb"],
                    "used_mb":   partition["used_mb"],
                    "usage_pct": pct,
                }

            )

            report.add_recommendation(

                priority="HIGH",

                title=f"Free disk space on {mount}",

                description=(
                    "Remove unnecessary files, rotate logs or expand "
                    f"the partition to ensure '{mount}' stays below "
                    "80% usage."
                )

            )

        elif pct >= 75:

            score -= 10

            fid = f"SYS-{finding_index:03d}"

            finding_index += 1

            report.add_finding(

                finding_id=fid,

                severity="MEDIUM",

                title=f"Disk partition usage high: {mount}",

                description=(
                    f"The partition mounted at '{mount}' is "
                    f"{pct}% full. Monitor disk usage to prevent "
                    "the partition from reaching critical levels."
                ),

                resource=mount,

                status="WARNING",

                details={
                    "mount":     mount,
                    "total_mb":  partition["total_mb"],
                    "used_mb":   partition["used_mb"],
                    "usage_pct": pct,
                }

            )

            report.add_recommendation(

                priority="MEDIUM",

                title=f"Monitor disk usage on {mount}",

                description=(
                    "Schedule regular disk usage reviews for "
                    f"'{mount}' and set up alerts when usage "
                    "exceeds 85%."
                )

            )

    # --------------------------------------------------
    # Memory pressure check
    # --------------------------------------------------

    if memory and memory.get("usage_pct", 0) >= 95:

        score -= 10

        fid = f"SYS-{finding_index:03d}"

        finding_index += 1

        report.add_finding(

            finding_id=fid,

            severity="MEDIUM",

            title="High memory usage detected",

            description=(
                f"RAM usage is at {memory['usage_pct']}%. "
                "Sustained high memory usage may indicate a "
                "memory leak or an underpowered host."
            ),

            resource="RAM",

            status="WARNING",

            details=memory

        )

        report.add_recommendation(

            priority="MEDIUM",

            title="Investigate memory usage",

            description=(
                "Run 'ps aux --sort=-%mem | head -20' to identify "
                "processes consuming the most memory."
            )

        )

    # --------------------------------------------------
    # Informational finding (system inventory baseline)
    # --------------------------------------------------

    report.add_finding(

        finding_id=f"SYS-{finding_index:03d}",

        severity="INFO",

        title="System inventory collected",

        description=(
            f"Host '{hostname}' is running "
            f"{os_release.get('NAME', 'Linux')} "
            f"{os_release.get('VERSION', '')} "
            f"with kernel {uname.get('kernel', 'unknown')} "
            f"on {uname.get('architecture', 'unknown')} architecture."
        ),

        resource=hostname,

        status="CLOSED",

        details={
            "hostname":  hostname,
            "os":        os_release.get("PRETTY_NAME", "unknown"),
            "kernel":    uname.get("kernel",       "unknown"),
            "cpu_count": cpu.get("count", 0),
            "total_ram": f"{memory.get('total_mb', 0)} MB",
        }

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


def collect_system_info():

    return {
        "hostname":   get_hostname(),
        "uname":      get_uname(),
        "cpu":        get_cpu_info(),
        "memory":     get_memory(),
        "disk":       get_disk_usage(),
        "uptime":     get_uptime(),
        "os_release": get_os_release(),
    }


# -----------------------------------------------------


def main():

    start = time.perf_counter()

    report = SecurityReport(

        skill_id="security_systeminfo",

        skill_name="System Information Collector",

        category="system"

    )

    try:

        sysinfo = collect_system_info()

        analyze_systeminfo(report, sysinfo)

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

            finding_id="SYS-ERR",

            severity="HIGH",

            title="Skill execution failed",

            description=str(e),

            resource="SystemInfo",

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
