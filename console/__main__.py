"""Run the console without Docker:  python -m console

Uses the Waitress server when installed (works on Windows), otherwise Flask's
built-in server. In Docker, gunicorn is used instead (see Dockerfile).
"""

import os

from . import create_app
from .config import ROOT


def load_dotenv(path: str) -> None:
    """Minimal .env loader (KEY=VALUE lines); real environment variables win."""
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


load_dotenv(os.path.join(ROOT, ".env"))
app = create_app()
host = os.environ.get("CONSOLE_HOST", "127.0.0.1")
port = int(os.environ.get("CONSOLE_PORT", "8000"))
print(f"Security Console running on http://{host}:{port}")
try:
    from waitress import serve

    serve(app, host=host, port=port, threads=16, channel_timeout=3600)
except ImportError:
    app.run(host=host, port=port, threaded=True, debug=False)
