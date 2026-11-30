"""Security Console: one web UI for SentinelHash (file integrity) and Network_Scanner."""

from __future__ import annotations

import hmac
import logging
import secrets
import threading
import time
from functools import wraps
from typing import Optional

from flask import (Flask, Response, abort, g, jsonify, redirect, render_template, request,
                   session, stream_with_context, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from .bus import EventBus
from .config import Config, add_vendor_paths
from .db import Database
from .logging_setup import configure_logging
from .metrics import Metrics

__version__ = "1.0.0"
log = logging.getLogger("console")

MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 300


def create_app(config: Optional[Config] = None, start_services: bool = True) -> Flask:
    config = config or Config.from_env()
    configure_logging(config.log_level)
    for warning in config.validate():
        log.warning(warning)
    add_vendor_paths()
    from .services import IntegrityService, NetworkService, Recorder  # needs vendor paths

    app = Flask(__name__)
    if config.trust_proxy:
        # Behind Render/nginx every request comes from the proxy; use the
        # X-Forwarded-* headers so login lockout and logs see the real client.
        from werkzeug.middleware.proxy_fix import ProxyFix

        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    app.config.update(
        SECRET_KEY=config.secret_key,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=config.cookie_secure,
        PERMANENT_SESSION_LIFETIME=8 * 3600,
    )

    db = Database(config.db_path)
    metrics = Metrics()
    metrics.info.labels(__version__).set(1)
    bus = EventBus()
    recorder = Recorder(db, metrics, bus)
    integrity = IntegrityService(config, recorder)
    network = NetworkService(config, recorder)
    recorder.refresh_unacked()

    password_hash = generate_password_hash(config.admin_password)
    failed_logins: dict = {}
    failed_lock = threading.Lock()

    app.extensions["console"] = {
        "config": config, "db": db, "metrics": metrics, "bus": bus,
        "integrity": integrity, "network": network, "recorder": recorder,
    }

    # ---------------------------------------------------------------- helpers
    def csrf_token() -> str:
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    app.jinja_env.globals.update(csrf_token=csrf_token, version=__version__,
                                 demo_login=config.demo_login, fim_demo=config.fim_demo)

    def check_csrf() -> None:
        sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        if not sent or not hmac.compare_digest(sent, session.get("csrf", "")):
            abort(400, description="Missing or invalid CSRF token")

    def login_required(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if not session.get("user"):
                if request.path.startswith("/api/") or request.path == "/stream":
                    return jsonify(error="authentication required"), 401
                return redirect(url_for("login", next=request.path))
            if request.method == "POST":
                check_csrf()
            return view(*args, **kwargs)
        return wrapper

    def admin_required(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if session.get("role") != "admin":
                return jsonify(error="the demo account can't do this; sign in as admin"), 403
            return view(*args, **kwargs)
        return wrapper

    # ------------------------------------------------------- request logging
    @app.before_request
    def _start_timer():
        g.started = time.perf_counter()

    @app.after_request
    def _after(response):
        endpoint = request.url_rule.rule if request.url_rule else "unmatched"
        duration = time.perf_counter() - g.get("started", time.perf_counter())
        if endpoint != "/stream":
            metrics.http_requests.labels(request.method, endpoint, response.status_code).inc()
            metrics.http_latency.labels(endpoint).observe(duration)
        level = logging.DEBUG if endpoint in ("/metrics", "/healthz", "/static/<path:filename>") else logging.INFO
        log.log(level, "request", extra={
            "method": request.method, "path": request.path, "status": response.status_code,
            "duration_ms": round(duration * 1000, 1), "remote": request.remote_addr,
            "user": session.get("user"),
        })
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        return response

    # ------------------------------------------------------------------ auth
    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        if request.method == "POST":
            check_csrf()
            ip = request.remote_addr or "?"
            with failed_lock:
                fails, locked_until = failed_logins.get(ip, (0, 0))
            if locked_until > time.time():
                error = "Too many failed attempts. Try again in a few minutes."
            else:
                user = request.form.get("username", "")
                ok_user = hmac.compare_digest(user, config.admin_user)
                ok_pass = check_password_hash(password_hash, request.form.get("password", ""))
                if ok_user and ok_pass:
                    with failed_lock:
                        failed_logins.pop(ip, None)
                    session.clear()
                    session.permanent = True
                    session["user"] = user
                    session["role"] = "admin"
                    recorder.record("system", "LOGIN", "info", f"{user} signed in", {"ip": ip})
                    target = request.args.get("next", "/")
                    return redirect(target if target.startswith("/") and not target.startswith("//") else "/")
                fails += 1
                lock = time.time() + LOCKOUT_SECONDS if fails >= MAX_FAILED_LOGINS else 0
                with failed_lock:
                    failed_logins[ip] = (0 if lock else fails, lock)
                recorder.record("system", "LOGIN_FAILED", "warning" if lock else "info",
                                f"Failed sign-in for '{user[:40]}'", {"ip": ip, "locked": bool(lock)})
                error = "Invalid username or password."
        return render_template("login.html", error=error), (401 if error else 200)

    @app.route("/login/demo", methods=["POST"])
    def login_demo():
        if not config.demo_login:
            abort(404)
        check_csrf()
        session.clear()
        session.permanent = True
        session["user"] = "demo"
        session["role"] = "viewer"
        return redirect("/")

    @app.route("/logout", methods=["POST"])
    def logout():
        check_csrf()
        session.clear()
        return redirect(url_for("login"))

    # ----------------------------------------------------------------- pages
    @app.route("/")
    @login_required
    def dashboard():
        return render_template("dashboard.html", page="dashboard")

    @app.route("/integrity")
    @login_required
    def integrity_page():
        return render_template("integrity.html", page="integrity")

    @app.route("/network")
    @login_required
    def network_page():
        return render_template("network.html", page="network")

    @app.route("/events")
    @login_required
    def events_page():
        return render_template("events.html", page="events")

    # ------------------------------------------------------------------- API
    @app.route("/api/overview")
    @login_required
    def api_overview():
        net = network.summary()
        integ = integrity.summary()
        unacked = db.unacked_counts()
        return jsonify(
            integrity={"files_tracked": integ["files_tracked"], "last_check": integ["last_check"],
                       "unacknowledged": unacked.get("integrity", 0), "running": integ["running"]},
            network={"online": sum(1 for d in net["devices"] if d["online"]), "known": len(net["devices"]),
                     "unacknowledged": unacked.get("network", 0), "scanning": net["scanning"],
                     "last_scan": (net["scans"][0] if net["scans"] else None), "demo": net["demo"],
                     "target": net["target"]},
            system={"unacknowledged": unacked.get("system", 0)},
            events_per_hour=db.events_per_hour(24),
            device_history=net["history"],
            recent_events=db.events(limit=15),
        )

    @app.route("/api/events")
    @login_required
    def api_events():
        source = request.args.get("source") or None
        if source not in (None, "integrity", "network", "system"):
            abort(400, description="unknown source")
        limit = request.args.get("limit", 200, type=int)
        return jsonify(events=db.events(source, limit, request.args.get("unacked") == "1"))

    @app.route("/api/events/ack", methods=["POST"])
    @login_required
    def api_ack():
        source = (request.get_json(silent=True) or {}).get("source")
        if source not in (None, "integrity", "network", "system"):
            abort(400, description="unknown source")
        count = db.acknowledge(source)
        if source in (None, "integrity"):
            integrity.monitor.acknowledge()
        recorder.refresh_unacked()
        bus.publish("acknowledged", {"source": source, "count": count})
        return jsonify(acknowledged=count)

    @app.route("/api/integrity")
    @login_required
    def api_integrity():
        data = integrity.summary()
        data["events"] = db.events("integrity", 100)
        return jsonify(data)

    @app.route("/api/integrity/check", methods=["POST"])
    @login_required
    def api_integrity_check():
        return jsonify(changes=integrity.check())

    @app.route("/api/integrity/rebaseline", methods=["POST"])
    @login_required
    @admin_required
    def api_rebaseline():
        integrity.rebaseline()
        return jsonify(integrity.summary())

    @app.route("/api/integrity/simulate", methods=["POST"])
    @login_required
    def api_simulate():
        if not config.fim_demo:
            abort(404)
        return jsonify(integrity.simulate_tamper())

    @app.route("/api/integrity/restore-demo", methods=["POST"])
    @login_required
    def api_restore_demo():
        if not config.fim_demo:
            abort(404)
        integrity.restore_demo()
        return jsonify(integrity.summary())

    @app.route("/api/network")
    @login_required
    def api_network():
        return jsonify(network.summary())

    @app.route("/api/network/scan", methods=["POST"])
    @login_required
    def api_scan():
        started = network.start_scan("manual")
        return jsonify(started=started), (202 if started else 409)

    @app.route("/stream")
    @login_required
    def stream():
        def generate():
            metrics.sse_clients.inc()
            try:
                yield from bus.stream()
            finally:
                metrics.sse_clients.dec()
        headers = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
        return Response(stream_with_context(generate()), mimetype="text/event-stream", headers=headers)

    # --------------------------------------------------------- observability
    @app.route("/healthz")
    def healthz():
        checks = {"database": False, "integrity_monitor": integrity.alive or not start_services,
                  "network_scheduler": network.alive or not start_services or config.scan_interval_minutes <= 0}
        try:
            checks["database"] = db.ping()
        except Exception:
            log.exception("Health check: database unavailable")
        healthy = all(checks.values())
        return jsonify(status="ok" if healthy else "degraded", version=__version__, checks=checks), (
            200 if healthy else 503)

    @app.route("/metrics")
    def metrics_endpoint():
        if config.metrics_token:
            sent = request.headers.get("Authorization", "")
            if not hmac.compare_digest(sent, f"Bearer {config.metrics_token}"):
                return Response("unauthorized\n", status=401, mimetype="text/plain")
        metrics.sse_clients.set(bus.subscriber_count)
        return Response(metrics.render(), mimetype="text/plain; version=0.0.4")

    @app.errorhandler(400)
    def bad_request(err):
        if request.path.startswith("/api/") or request.is_json:
            return jsonify(error=err.description), 400
        return Response(err.description, status=400, mimetype="text/plain")

    if start_services:
        integrity.start()
        network.start()
        recorder.record("system", "STARTED", "info", f"Security Console {__version__} started", {
            "fim_targets": config.fim_targets, "scan_demo": config.scan_demo})

    return app
