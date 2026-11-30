"""Runtime configuration, read from environment variables (see .env.example)."""

from __future__ import annotations

import os
import secrets
import sys
from dataclasses import dataclass, field
from typing import List

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VENDOR_PATHS = [
    os.path.join(ROOT, "vendor", "SentinelHash"),
    os.path.join(ROOT, "vendor", "Network_Scanner"),
]


def add_vendor_paths() -> None:
    """Make the SentinelHash (monitor.py) and Network_Scanner (scanner.py) modules importable."""
    for path in VENDOR_PATHS:
        if not os.path.isfile(os.path.join(path, "README.md")):
            raise RuntimeError(
                f"{path} is empty. Clone with --recursive or run: git submodule update --init"
            )
        if path not in sys.path:
            sys.path.insert(0, path)


def _bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def _list(name: str, default: str) -> List[str]:
    raw = os.environ.get(name, default)
    # Accept both the OS path separator and commas so .env files are portable.
    parts = raw.replace(",", os.pathsep).split(os.pathsep)
    return [p.strip() for p in parts if p.strip()]


@dataclass
class Config:
    admin_user: str = "admin"
    admin_password: str = ""
    secret_key: str = ""
    cookie_secure: bool = False
    data_dir: str = os.path.join(ROOT, "data")
    metrics_token: str = ""
    log_level: str = "INFO"

    fim_targets: List[str] = field(default_factory=lambda: [os.path.join(ROOT, "watched")])
    fim_interval: float = 5.0

    scan_target: str = "auto"
    scan_interval_minutes: float = 15.0
    scan_ports: str = ""
    scan_resolve: bool = True
    scan_timeout: float = 2.0
    scan_demo: bool = False

    @property
    def db_path(self) -> str:
        return os.path.join(self.data_dir, "console.db")

    @property
    def baseline_path(self) -> str:
        return os.path.join(self.data_dir, "fim-baseline.json")

    @classmethod
    def from_env(cls) -> "Config":
        cfg = cls(
            admin_user=os.environ.get("CONSOLE_ADMIN_USER", "admin"),
            admin_password=os.environ.get("CONSOLE_ADMIN_PASSWORD", ""),
            secret_key=os.environ.get("CONSOLE_SECRET_KEY", ""),
            cookie_secure=_bool("CONSOLE_COOKIE_SECURE"),
            data_dir=os.environ.get("CONSOLE_DATA_DIR", os.path.join(ROOT, "data")),
            metrics_token=os.environ.get("METRICS_TOKEN", ""),
            log_level=os.environ.get("CONSOLE_LOG_LEVEL", "INFO").upper(),
            fim_targets=_list("FIM_TARGETS", os.path.join(ROOT, "watched")),
            fim_interval=float(os.environ.get("FIM_INTERVAL", "5")),
            scan_target=os.environ.get("SCAN_TARGET", "auto"),
            scan_interval_minutes=float(os.environ.get("SCAN_INTERVAL_MINUTES", "15")),
            scan_ports=os.environ.get("SCAN_PORTS", ""),
            scan_resolve=_bool("SCAN_RESOLVE", True),
            scan_timeout=float(os.environ.get("SCAN_TIMEOUT", "2")),
            scan_demo=_bool("SCAN_DEMO"),
        )
        return cfg

    def validate(self) -> List[str]:
        """Return a list of warnings; raise for settings the app cannot run without."""
        if len(self.admin_password) < 8:
            raise RuntimeError(
                "Set CONSOLE_ADMIN_PASSWORD (at least 8 characters) before starting the console."
            )
        warnings = []
        if not self.secret_key:
            self.secret_key = secrets.token_hex(32)
            warnings.append("CONSOLE_SECRET_KEY not set; sessions will reset on every restart.")
        if self.fim_interval <= 0:
            raise RuntimeError("FIM_INTERVAL must be greater than 0")
        return warnings
