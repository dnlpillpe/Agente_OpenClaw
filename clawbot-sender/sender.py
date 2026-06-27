"""
Report Sender - ClawBot

Responsabilidad única:
- Buscar recursivamente todos los reportes JSON generados por las Agent Skills.
- Enviarlos al backend FastAPI.
- Evitar reenviar reportes ya enviados utilizando execution.timestamp.
"""

import argparse
import json
import logging
import shutil
import time
from datetime import datetime
from pathlib import Path

import requests

from config import SenderConfig, load_config

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)

logger = logging.getLogger("report_sender")


# ------------------------------------------------------------------


def get_pending_files(plugin_skills_dir: Path) -> list[Path]:
    """
    Busca todos los JSON ubicados dentro de cualquier carpeta
    */results/*.json de forma recursiva.
    """

    if not plugin_skills_dir.exists():
        return []

    return sorted(
        p
        for p in plugin_skills_dir.rglob("results/*.json")
        if p.is_file()
    )


# ------------------------------------------------------------------


def build_headers(config: SenderConfig) -> dict:

    headers = {
        "Content-Type": "application/json"
    }

    if config.api_key:
        headers["X-API-Key"] = config.api_key

    return headers


# ------------------------------------------------------------------


def already_uploaded(timestamp: str, config: SenderConfig) -> bool:
    """
    Consulta al backend si ya existe un reporte con ese timestamp.
    """

    url = f"{config.backend_url}/api/reports/exists"

    try:

        response = requests.get(
            url,
            params={"timestamp": timestamp},
            headers=build_headers(config),
            timeout=config.timeout,
        )

        if response.status_code != 200:
            return False

        return response.json().get("exists", False)

    except requests.RequestException:

        return False


# ------------------------------------------------------------------


def send_report(filepath: Path, config: SenderConfig) -> bool:

    try:

        with open(filepath, "r", encoding="utf-8") as f:
            payload = json.load(f)

    except json.JSONDecodeError as exc:

        logger.error(
            "JSON inválido en %s: %s",
            filepath.name,
            exc
        )

        return False

    timestamp = (
        payload
        .get("execution", {})
        .get("timestamp")
    )

    if timestamp and already_uploaded(timestamp, config):

        logger.info(
            "Reporte ya existente (timestamp=%s): %s",
            timestamp,
            filepath.name
        )

        return True

    url = f"{config.backend_url}/api/reports"

    try:

        response = requests.post(
            url,
            json=payload,
            headers=build_headers(config),
            timeout=config.timeout,
        )

    except requests.RequestException as exc:

        logger.error(
            "Error de red enviando %s: %s",
            filepath.name,
            exc
        )

        return False

    if response.status_code == 201:

        data = response.json()

        logger.info(
            "Enviado OK: %s -> report_id=%s skill=%s score=%s",
            filepath.name,
            data.get("report_id"),
            data.get("skill_id"),
            data.get("security_score"),
        )

        return True

    logger.error(
        "Backend rechazó %s (HTTP %s): %s",
        filepath.name,
        response.status_code,
        response.text[:500],
    )

    return False


# ------------------------------------------------------------------


def move_file(filepath: Path, destination_dir: Path):

    destination_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    timestamp = datetime.now().strftime("%Y%m%d%H%M%S")

    destination = destination_dir / (
        f"{timestamp}_{filepath.name}"
    )

    shutil.move(
        str(filepath),
        str(destination)
    )


# ------------------------------------------------------------------


def process_once(config: SenderConfig):

    plugin_skills_dir = Path(config.results_dir)

    sent_dir = Path(config.sent_dir)

    failed_dir = Path(config.failed_dir)

    pending = get_pending_files(plugin_skills_dir)

    if not pending:

        logger.info(
            "No hay reportes pendientes."
        )

        return 0

    logger.info(
        "Procesando %d reporte(s)...",
        len(pending)
    )

    sent_count = 0

    for filepath in pending:

        success = send_report(
            filepath,
            config
        )

        move_file(
            filepath,
            sent_dir if success else failed_dir
        )

        if success:
            sent_count += 1

    logger.info(
        "Listo: %d enviados, %d fallidos",
        sent_count,
        len(pending) - sent_count
    )

    return sent_count


# ------------------------------------------------------------------


def watch(config: SenderConfig):

    logger.info(

        "Modo watch activo. Revisando '%s' cada %ds.",

        config.results_dir,

        config.poll_interval,

    )

    try:

        while True:

            process_once(config)

            time.sleep(config.poll_interval)

    except KeyboardInterrupt:

        logger.info("Detenido.")


# ------------------------------------------------------------------


def main():

    parser = argparse.ArgumentParser(
        description="ClawBot Report Sender"
    )

    parser.add_argument(
        "--watch",
        action="store_true",
        help="Monitorea continuamente las carpetas results."
    )

    args = parser.parse_args()

    config = load_config()

    logger.info(
        "Backend destino: %s",
        config.backend_url
    )

    if args.watch:

        watch(config)

    else:

        process_once(config)


# ------------------------------------------------------------------

if __name__ == "__main__":
    main()