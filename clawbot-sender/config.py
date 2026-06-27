"""Carga y valida la configuración del Report Sender desde variables de entorno."""

import os
from dataclasses import dataclass

from dotenv import load_dotenv

load_dotenv()


@dataclass
class SenderConfig:
    backend_url: str
    api_key: str | None
    results_dir: str
    sent_dir: str
    failed_dir: str
    poll_interval: int
    timeout: int


def load_config() -> SenderConfig:
    backend_url = os.getenv("BACKEND_URL", "").rstrip("/")
    if not backend_url:
        raise SystemExit(
            "BACKEND_URL no está configurado. Copia .env.example a .env "
            "y completa la URL de tu backend en Render."
        )

    return SenderConfig(
        backend_url=backend_url,
        api_key=os.getenv("REPORT_API_KEY") or None,
        results_dir=os.getenv("RESULTS_DIR", "results"),
        sent_dir=os.getenv("SENT_DIR", "results/sent"),
        failed_dir=os.getenv("FAILED_DIR", "results/failed"),
        poll_interval=int(os.getenv("POLL_INTERVAL_SECONDS", "30")),
        timeout=int(os.getenv("REQUEST_TIMEOUT_SECONDS", "15")),
    )
