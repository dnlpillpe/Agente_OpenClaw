# ClawBot Report Sender

Programa independiente, escrito en Python, que lee los reportes JSON
generados por las Agent Skills desde una carpeta local y los envía al
backend de ClawBot mediante HTTPS POST.

Este componente **no valida ni interpreta** el contenido de los reportes
más allá de poder leerlos como JSON: toda la validación de esquema ocurre
en el backend. Su única responsabilidad es transportar los archivos.

## Instalación

```bash
pip install -r requirements.txt
cp .env.example .env
```

Editá `.env` y completá `BACKEND_URL` con la URL real de tu backend en
Render (por ejemplo `https://clawbot-backend-iilk.onrender.com`), y
`REPORT_API_KEY` si configuraste autenticación en el backend.

## Uso

**Modo único** (procesa lo que haya en `results/` y termina):

```bash
python sender.py
```

**Modo watch** (corre en bucle, revisando la carpeta cada N segundos,
definido por `POLL_INTERVAL_SECONDS` en `.env`):

```bash
python sender.py --watch
```

## Cómo funciona

1. Busca todos los archivos `*.json` dentro de `RESULTS_DIR` (por defecto `results/`).
2. Por cada archivo, lo lee y lo envía vía `POST {BACKEND_URL}/api/reports`,
   incluyendo el header `X-API-Key` si está configurado.
3. Si el backend responde `201` (aceptado), el archivo se mueve a
   `results/sent/`, con un prefijo de timestamp para evitar colisiones de nombres.
4. Si el backend responde con error (por ejemplo `422` por esquema
   inválido, o `401` por API key incorrecta) o si el JSON está mal
   formado, el archivo se mueve a `results/failed/` para que puedas
   inspeccionarlo manualmente. El sender nunca borra un reporte.

Cada skill debe escribir su archivo de salida directamente dentro de
`results/` (por ejemplo `results/security_ports_20260616.json`); el
sender se encarga del resto.

## Dejarlo corriendo de forma automática en Kali

La forma más simple es un cron job que ejecute el modo único
periódicamente. Por ejemplo, cada 5 minutos:

```bash
crontab -e
```

Agregá la línea (ajustando las rutas a donde clonaste el proyecto):

```
*/5 * * * * cd /ruta/a/clawbot-sender && /usr/bin/python3 sender.py >> sender.log 2>&1
```

Alternativamente, si preferís un proceso siempre activo en lugar de
cron, podés usar el modo `--watch` dentro de un servicio `systemd` o
una sesión de `tmux`/`screen`.

## Reintentar reportes fallidos

Los archivos en `results/failed/` no se reenvían automáticamente (para
evitar bucles infinitos si el reporte sigue siendo inválido). Para
reintentarlos manualmente, una vez corregido el problema, movelos de
nuevo a `results/` y volvé a correr `sender.py`.

## Variables de entorno

| Variable                  | Descripción                                         | Default |
|----------------------------|------------------------------------------------------|---------|
| `BACKEND_URL`              | URL base del backend (sin slash final)               | — (obligatoria) |
| `REPORT_API_KEY`           | API key a enviar en `X-API-Key`                      | (vacío) |
| `RESULTS_DIR`              | Carpeta donde las skills depositan los JSON           | `results` |
| `SENT_DIR`                 | Carpeta destino para reportes enviados con éxito       | `results/sent` |
| `FAILED_DIR`               | Carpeta destino para reportes rechazados/erróneos      | `results/failed` |
| `POLL_INTERVAL_SECONDS`    | Intervalo de espera en modo `--watch`                  | `30` |
| `REQUEST_TIMEOUT_SECONDS`  | Timeout de cada request HTTP                           | `15` |
