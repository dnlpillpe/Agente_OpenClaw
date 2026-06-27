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
    / "security_users.json"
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


def read_passwd_entries():

    code, stdout, stderr = run_command("cat /etc/passwd")

    if code != 0:
        return None, stderr

    entries = []

    for line in stdout.splitlines():

        line = line.strip()

        if not line or line.startswith("#"):
            continue

        parts = line.split(":")

        if len(parts) < 7:
            continue

        entries.append({
            "username":  parts[0],
            "uid":       int(parts[2]) if parts[2].isdigit() else -1,
            "gid":       int(parts[3]) if parts[3].isdigit() else -1,
            "shell":     parts[6],
        })

    return entries, None


# -----------------------------------------------------


def get_sudo_members():

    code, stdout, stderr = run_command("getent group sudo")

    if code != 0:
        # try the wheel group as fallback
        code, stdout, stderr = run_command("getent group wheel")

    if code != 0 or not stdout:
        return []

    # format: groupname:password:gid:member1,member2,...
    parts = stdout.split(":")

    if len(parts) < 4 or not parts[3]:
        return []

    return [m.strip() for m in parts[3].split(",") if m.strip()]


# -----------------------------------------------------


def get_password_status(username):

    code, stdout, stderr = run_command(f"passwd -S {username}")

    if code != 0:

        # Any non-zero returncode on an account we don't own means
        # we lack privileges to inspect it — regardless of the exact
        # error wording (e.g. "You may not view or modify password
        # information for X", "Permission denied", "Only root can do that").
        return "PERMISSION_DENIED", stderr

    parts = stdout.split()

    if len(parts) < 2:
        return "UNKNOWN", stdout

    # passwd -S output: username STATUS date min max warn inact
    # STATUS: P (password set), NP (no password), L (locked)
    status_code = parts[1].upper()

    if status_code == "L":
        return "LOCKED", stdout

    if status_code == "NP":
        return "NO_PASSWORD", stdout

    return "PASSWORD_SET", stdout


# -----------------------------------------------------


def collect_user_data():

    entries, err = read_passwd_entries()

    if entries is None:
        return None, err

    sudo_members = get_sudo_members()

    uid0_accounts = [
        e for e in entries if e["uid"] == 0
    ]

    regular_accounts = [
        e for e in entries if e["uid"] >= 1000
    ]

    system_accounts = [
        e for e in entries
        if 0 < e["uid"] < 1000
    ]

    password_statuses = {}
    permission_denied = False

    for entry in regular_accounts:

        status, _ = get_password_status(entry["username"])

        password_statuses[entry["username"]] = status

        if status == "PERMISSION_DENIED":
            permission_denied = True

    return {
        "all_entries":        entries,
        "uid0_accounts":      uid0_accounts,
        "regular_accounts":   regular_accounts,
        "system_accounts":    system_accounts,
        "sudo_members":       sudo_members,
        "password_statuses":  password_statuses,
        "permission_denied":  permission_denied,
    }, None


# -----------------------------------------------------


def analyze_users(report, data):

    uid0_accounts     = data["uid0_accounts"]
    regular_accounts  = data["regular_accounts"]
    sudo_members      = data["sudo_members"]
    password_statuses = data["password_statuses"]
    permission_denied = data["permission_denied"]

    # ---- metadata ----

    report.set_metadata("last_check",        datetime.utcnow().isoformat() + "Z")
    report.set_metadata("total_accounts",    len(data["all_entries"]))
    report.set_metadata("system_accounts",   len(data["system_accounts"]))
    report.set_metadata("regular_accounts",  len(regular_accounts))
    report.set_metadata("uid0_accounts",     len(uid0_accounts))
    report.set_metadata("sudo_members",      sudo_members)
    report.set_metadata("sudo_count",        len(sudo_members))

    no_password_accounts = [
        u for u, s in password_statuses.items()
        if s == "NO_PASSWORD"
    ]

    locked_accounts = [
        u for u, s in password_statuses.items()
        if s == "LOCKED"
    ]

    report.set_metadata("locked_accounts",       locked_accounts)
    report.set_metadata("no_password_accounts",  no_password_accounts)
    report.set_metadata("passwd_check_limited",  permission_denied)

    # ---- score tracking ----

    score = 100

    # --------------------------------------------------
    # UID 0 check
    # --------------------------------------------------

    non_root_uid0 = [
        a for a in uid0_accounts
        if a["username"] != "root"
    ]

    if non_root_uid0:

        score -= 40

        names = ", ".join(a["username"] for a in non_root_uid0)

        report.add_finding(

            finding_id="USR-001",

            severity="CRITICAL",

            title="Multiple UID 0 accounts detected",

            description=(
                f"The following accounts have UID 0 (root-equivalent) "
                f"in addition to the root account: {names}. "
                "This significantly increases the attack surface."
            ),

            resource="/etc/passwd",

            status="OPEN",

            details={
                "accounts": [a["username"] for a in non_root_uid0]
            }

        )

        report.add_recommendation(

            priority="CRITICAL",

            title="Remove extra UID 0 accounts",

            description=(
                "Assign a non-zero UID to accounts that do not "
                "require root-level access, or remove them if they "
                "are not needed."
            )

        )

    else:

        report.add_finding(

            finding_id="USR-001",

            severity="INFO",

            title="Single UID 0 account (root)",

            description=(
                "Only the root account holds UID 0. "
                "No extra root-equivalent accounts were detected."
            ),

            resource="/etc/passwd",

            status="CLOSED"

        )

    # --------------------------------------------------
    # Sudo members check
    # --------------------------------------------------

    if len(sudo_members) > 3:

        score -= 20

        report.add_finding(

            finding_id="USR-002",

            severity="HIGH",

            title="Excessive sudo group members",

            description=(
                f"{len(sudo_members)} accounts belong to the sudo group. "
                "Granting administrative privileges to a large number of "
                "users increases the risk of privilege misuse."
            ),

            resource="sudo group",

            status="OPEN",

            details={
                "members": sudo_members
            }

        )

        report.add_recommendation(

            priority="HIGH",

            title="Review sudo group membership",

            description=(
                "Apply the principle of least privilege. "
                "Remove accounts from the sudo group that do not "
                "require administrative access."
            )

        )

    elif sudo_members:

        report.add_finding(

            finding_id="USR-002",

            severity="INFO",

            title="Sudo group membership within acceptable range",

            description=(
                f"{len(sudo_members)} account(s) belong to the sudo group: "
                f"{', '.join(sudo_members)}."
            ),

            resource="sudo group",

            status="CLOSED",

            details={
                "members": sudo_members
            }

        )

    # --------------------------------------------------
    # No-password accounts check
    # --------------------------------------------------

    if no_password_accounts:

        score -= 40

        names = ", ".join(no_password_accounts)

        report.add_finding(

            finding_id="USR-003",

            severity="CRITICAL",

            title="Accounts without a password detected",

            description=(
                f"The following accounts have no password set: {names}. "
                "This allows unauthenticated local access."
            ),

            resource="/etc/passwd",

            status="OPEN",

            details={
                "accounts": no_password_accounts
            }

        )

        report.add_recommendation(

            priority="CRITICAL",

            title="Set passwords for all active accounts",

            description=(
                "Use passwd <username> to set a strong password "
                "for each account that requires local or remote access, "
                "or lock accounts that are not in use."
            )

        )

    # --------------------------------------------------
    # Locked accounts (informational)
    # --------------------------------------------------

    if locked_accounts:

        report.add_finding(

            finding_id="USR-004",

            severity="LOW",

            title="Locked accounts detected",

            description=(
                f"The following accounts are locked: "
                f"{', '.join(locked_accounts)}. "
                "Locked accounts cannot log in, which is expected "
                "for service or system accounts."
            ),

            resource="/etc/shadow",

            status="CLOSED",

            details={
                "accounts": locked_accounts
            }

        )

    # --------------------------------------------------
    # Permission denied on passwd -S
    # --------------------------------------------------

    if permission_denied:

        score = min(score, 70)

        report.add_finding(

            finding_id="USR-005",

            severity="MEDIUM",

            title="Password status could not be verified for all accounts",

            description=(
                "The skill was unable to read password status for one or "
                "more accounts because administrator privileges are required. "
                "The audit result is incomplete."
            ),

            resource="/etc/shadow",

            status="UNKNOWN",

            details={
                "requires_root": True
            }

        )

        report.add_recommendation(

            priority="MEDIUM",

            title="Run with elevated privileges",

            description=(
                "Execute this skill using sudo to obtain complete "
                "password status for all local accounts."
            )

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

        skill_id="security_users",

        skill_name="User Account Analyzer",

        category="system"

    )

    try:

        data, error = collect_user_data()

        if data is None:

            report.set_status("error")

            report.set_score(0)

            report.set_metadata("last_check",       datetime.utcnow().isoformat() + "Z")
            report.set_metadata("execution_error",  error)

            report.add_finding(

                finding_id="USR-ERR",

                severity="HIGH",

                title="Unable to read user account data",

                description=(
                    f"Could not read /etc/passwd: {error}"
                ),

                resource="/etc/passwd",

                status="UNKNOWN"

            )

        else:

            analyze_users(report, data)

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

            finding_id="USR-ERR",

            severity="HIGH",

            title="Skill execution failed",

            description=str(e),

            resource="UserAccounts",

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
