# 🛡️ Security Console

One deployable, observable web console for two of my security tools:

| Tool | What it does in the console |
|---|---|
| [**SentinelHash**](https://github.com/Mjubane5/SentinelHash) | SHA-256 file integrity monitoring: alerts when a watched file is modified, deleted or created |
| [**Network Asset Scanner**](https://github.com/Mjubane5/Network_Scanner) | Scheduled ARP scans: keeps an inventory of every device on the LAN and alerts when a new one appears |

Both projects are pulled in as **git submodules** (`vendor/`), so the console reuses their code directly rather than copying it.

## ✨ Features
* **Live dashboard:** KPI tiles, a 24-hour event chart, device trend chart and pop-up alerts, pushed to the browser with Server-Sent Events.
* **File Integrity page:** the trusted baseline, a change timeline with old → new hashes, plus "Check now", "Acknowledge" and "Accept current state" buttons.
* **Network page:** device inventory (IP, MAC, vendor, hostname, open ports, first/last seen), online/offline status, scan history and a "Scan now" button.
* **Event log:** every security and system event, filterable by source, with an acknowledgement workflow.
* **Persistent history:** SQLite keeps events, scans and devices across restarts. The integrity baseline is saved too, so **files changed while the console was down are still caught**.

### Observability
| Signal | Where |
|---|---|
| **Metrics** | `GET /metrics` (Prometheus): events, open alerts, devices online/known, scan count and duration, integrity check duration, HTTP rate and latency |
| **Health** | `GET /healthz`: database, integrity monitor and scan scheduler status (`200` ok / `503` degraded); also used by the Docker `HEALTHCHECK` |
| **Logs** | Structured JSON on stdout: one line per request and per security event, ready for Loki, ELK or CloudWatch |
| **Dashboards & alerting** | Optional Prometheus + Grafana stack with a pre-built dashboard and alert rules (console down, integrity violation, monitor stalled, new device, failing scans) |

### Security
* Login with a salted password hash, 8-hour sessions, and a 5-minute lockout after 5 failed attempts
* CSRF tokens on every state-changing request; `HttpOnly`/`SameSite` cookies (`Secure` when behind HTTPS)
* All server data is rendered with `textContent` (no XSS from file names, hostnames or vendors)
* Security headers (`X-Frame-Options`, `nosniff`, `Referrer-Policy`); the redirect after login can't send you to another site
* Container drops all Linux capabilities except `NET_RAW`, which ARP scanning needs; the watched folder is mounted read-only
* Optional bearer token on `/metrics`

## 🏗️ Architecture
```
Browser ──HTTP/SSE──▶ Flask app (gunicorn, 1 worker × 16 threads)
                        ├── IntegrityService ──▶ vendor/SentinelHash/monitor.py
                        ├── NetworkService   ──▶ vendor/Network_Scanner/scanner.py
                        ├── Recorder ──▶ SQLite (/data) · Prometheus metrics · JSON logs · SSE bus
                        └── /metrics, /healthz ◀── Prometheus ◀── Grafana
```

## 🚀 Deploy with Docker
```bash
git clone --recursive https://github.com/Mjubane5/security-console.git
cd security-console
cp .env.example .env          # set CONSOLE_ADMIN_PASSWORD and CONSOLE_SECRET_KEY
docker compose up -d --build  # console on http://<host>:8000

# Optional: Prometheus (:9090) + Grafana (:3000) with the dashboard pre-loaded
docker compose --profile monitoring up -d
```

**Docker Desktop (Windows / macOS):** add the Desktop override. It publishes the UI on `http://localhost:8000` and turns on demo scanning:
```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.desktop.yml --profile monitoring up -d
```

* **What gets watched:** set `WATCH_DIR` in `.env` to the host folder to protect (e.g. `/etc/nginx`). It's mounted read-only.
* **Real LAN scanning needs a Linux host** (a home server, Raspberry Pi or Linux laptop) because it relies on host networking. Docker Desktop runs containers inside a VM, and its "host networking" option forwards TCP/UDP only, not ARP. So on Windows/macOS, scanning runs in demo mode. File integrity monitoring works fully everywhere.
* **Grafana login:** `admin` / `GRAFANA_ADMIN_PASSWORD`. If that's empty, it's `admin` / `admin` and Grafana makes you change it on first login.
* **On a cloud VM**, ARP only sees the cloud subnet. File integrity monitoring is the main use there.
* **Exposed to the internet?** Put it behind a TLS reverse proxy (Caddy, nginx, Cloudflare Tunnel) and set `CONSOLE_COOKIE_SECURE=1`.

## 💻 Run locally without Docker
```bash
git clone --recursive https://github.com/Mjubane5/security-console.git
cd security-console
python -m venv .venv && .venv/Scripts/activate      # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env    # set a password; SCAN_DEMO=1 if Npcap isn't installed
python -m console       # http://127.0.0.1:8000
```
On Windows, real network scans need [Npcap](https://npcap.com) (with "WinPcap API-compatible Mode") and an Administrator terminal.

## ⚙️ Configuration
Everything is set through environment variables; [`.env.example`](.env.example) lists them all with explanations. The main ones:

| Variable | Default | Purpose |
|---|---|---|
| `CONSOLE_ADMIN_PASSWORD` | (required) | Login password (8+ characters) |
| `CONSOLE_SECRET_KEY` | random | Session signing key; set it so logins survive restarts |
| `FIM_TARGETS` / `WATCH_DIR` | `./watched` | What SentinelHash protects |
| `FIM_INTERVAL` | `5` | Seconds between integrity checks |
| `SCAN_TARGET` | `auto` | CIDR range to scan, or `auto` |
| `SCAN_INTERVAL_MINUTES` | `15` | Scheduled scan frequency (`0` = manual only) |
| `SCAN_PORTS` | (empty) | e.g. `22,80,443` or `common` |
| `SCAN_DEMO` | `0` | Simulated devices for demos |
| `METRICS_TOKEN` | (empty) | Require a bearer token on `/metrics` |

## 🔌 API
All endpoints need a signed-in session. `POST` requests need the `X-CSRF-Token` header.

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/overview` | KPIs, charts and recent events |
| GET | `/api/events?source=&unacked=1&limit=` | Event log |
| POST | `/api/events/ack` | Acknowledge events (`{"source": "integrity"}` or all) |
| GET | `/api/integrity` | Baseline and integrity events |
| POST | `/api/integrity/check` · `/api/integrity/rebaseline` | Check now · accept the current state |
| GET | `/api/network` | Devices, scans and trend |
| POST | `/api/network/scan` | Start a scan (`202`, or `409` if one is already running) |
| GET | `/stream` | Server-Sent Events: live updates |

## 🧪 Tests
```bash
python -m unittest discover -s tests -v
```

## ⚖️ Ethical use
Only monitor systems and scan networks that you own or have written permission to test.
