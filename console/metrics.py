"""Prometheus metrics exposed at /metrics."""

from __future__ import annotations

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, generate_latest


class Metrics:
    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        r = self.registry

        self.info = Gauge("console_info", "Build information", ["version"], registry=r)
        self.http_requests = Counter(
            "console_http_requests_total", "HTTP requests", ["method", "endpoint", "status"], registry=r
        )
        self.http_latency = Histogram(
            "console_http_request_seconds", "HTTP request latency", ["endpoint"], registry=r
        )
        self.events = Counter(
            "console_events_total", "Security events recorded", ["source", "kind", "severity"], registry=r
        )
        self.unacked = Gauge("console_unacknowledged_alerts", "Alerts awaiting acknowledgement", ["source"], registry=r)
        self.sse_clients = Gauge("console_live_clients", "Browsers connected to the live stream", registry=r)

        self.fim_files = Gauge("fim_files_tracked", "Files under integrity monitoring", registry=r)
        self.fim_last_check = Gauge("fim_last_check_timestamp_seconds", "Unix time of the last integrity check", registry=r)
        self.fim_check_seconds = Histogram("fim_check_duration_seconds", "Time to hash all watched files", registry=r)

        self.scans = Counter("network_scans_total", "Network scans run", ["status", "trigger"], registry=r)
        self.scan_seconds = Histogram(
            "network_scan_duration_seconds", "Network scan duration",
            buckets=(1, 2, 5, 10, 20, 30, 60, 120, 300), registry=r,
        )
        self.devices_online = Gauge("network_devices_online", "Devices that answered the last scan", registry=r)
        self.devices_known = Gauge("network_devices_known", "Devices ever seen", registry=r)
        self.last_scan = Gauge("network_last_scan_timestamp_seconds", "Unix time of the last completed scan", registry=r)

    def render(self) -> bytes:
        return generate_latest(self.registry)
