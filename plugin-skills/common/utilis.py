#!/usr/bin/env python3

import subprocess
import time


def run_command(command: str):
    """
    Execute a shell command and return stdout, stderr and exit code.
    """

    result = subprocess.run(
        command,
        shell=True,
        capture_output=True,
        text=True
    )

    return {
        "stdout": result.stdout.strip(),
        "stderr": result.stderr.strip(),
        "returncode": result.returncode
    }


def current_millis():
    """
    Return current timestamp in milliseconds.
    """
    return int(time.time() * 1000)