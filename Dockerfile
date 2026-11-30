FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CONSOLE_DATA_DIR=/data \
    FIM_TARGETS=/watched

# libpcap lets Scapy send/receive raw ARP frames; curl is for the health check.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpcap0.8 curl \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY vendor/SentinelHash/monitor.py vendor/SentinelHash/README.md vendor/SentinelHash/
COPY vendor/Network_Scanner/scanner.py vendor/Network_Scanner/README.md vendor/Network_Scanner/
COPY console/ console/
COPY wsgi.py .

RUN mkdir -p /data /watched
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS http://127.0.0.1:${PORT:-${CONSOLE_PORT:-8000}}/healthz || exit 1

# PORT is set by hosts like Render; CONSOLE_PORT otherwise.
# One worker process (the monitors run in-process); threads serve the UI and live streams.
# Request logs come from the app itself as JSON, so gunicorn's access log is off.
CMD ["sh", "-c", "exec gunicorn wsgi:app --bind 0.0.0.0:${PORT:-${CONSOLE_PORT:-8000}} --workers 1 --threads 16 --worker-class gthread --timeout 0"]
