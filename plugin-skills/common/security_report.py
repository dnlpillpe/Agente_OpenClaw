#!/usr/bin/env python3

import json
import os
import platform
import socket
from datetime import datetime
from pathlib import Path


class SecurityReport:

    def __init__(
        self,
        skill_id: str,
        skill_name: str,
        category: str,
        agent_name: str = "ClawBot",
        agent_version: str = "1.0"
    ):

        self.report = {

            "report_version": "1.0",

            "agent": {
                "name": agent_name,
                "version": agent_version
            },

            "skill": {
                "id": skill_id,
                "name": skill_name,
                "category": category
            },

            "execution": {
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "hostname": socket.gethostname(),
                "os": platform.platform(),
                "duration_ms": 0
            },

            "summary": {
                "status": "healthy",
                "security_score": 100,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "info": 0
            },

            "findings": [],

            "recommendations": [],

            "metadata": {}
        }

    # -----------------------------------------------------

    def add_finding(
        self,
        finding_id,
        severity,
        title,
        description,
        resource,
        status,
        details=None
    ):

        severity = severity.upper()

        self.report["findings"].append({

            "id": finding_id,

            "severity": severity,

            "title": title,

            "description": description,

            "resource": resource,

            "status": status,

            "details": details or {}

        })

        if severity == "CRITICAL":
            self.report["summary"]["critical"] += 1

        elif severity == "HIGH":
            self.report["summary"]["high"] += 1

        elif severity == "MEDIUM":
            self.report["summary"]["medium"] += 1

        elif severity == "LOW":
            self.report["summary"]["low"] += 1

        else:
            self.report["summary"]["info"] += 1

    # -----------------------------------------------------

    def add_recommendation(
        self,
        priority,
        title,
        description
    ):

        self.report["recommendations"].append({

            "priority": priority.upper(),

            "title": title,

            "description": description

        })

    # -----------------------------------------------------

    def set_metadata(self, key, value):

        self.report["metadata"][key] = value

    # -----------------------------------------------------

    def set_score(self, score):

        self.report["summary"]["security_score"] = max(
            0,
            min(100, int(score))
        )

    # -----------------------------------------------------

    def set_status(self, status):

        self.report["summary"]["status"] = status

    # -----------------------------------------------------

    def set_duration(self, milliseconds):

        self.report["execution"]["duration_ms"] = milliseconds

    # -----------------------------------------------------

    def save(self, filepath):

        Path(os.path.dirname(filepath)).mkdir(
            parents=True,
            exist_ok=True
        )

        with open(filepath, "w") as f:
            json.dump(
                self.report,
                f,
                indent=4
            )

    # -----------------------------------------------------

    def to_json(self):

        return json.dumps(
            self.report,
            indent=4
        )

    # -----------------------------------------------------

    def to_dict(self):

        return self.report