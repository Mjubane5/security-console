import os
import re
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from console import create_app  # noqa: E402
from console.config import Config  # noqa: E402

PASSWORD = "correct-horse-battery"


class ConsoleTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.watched = os.path.join(self.tmp, "watched")
        os.makedirs(self.watched)
        self.file = os.path.join(self.watched, "config.ini")
        with open(self.file, "w") as fh:
            fh.write("v1")
        self.config = Config(
            admin_password=PASSWORD, secret_key="test", data_dir=os.path.join(self.tmp, "data"),
            fim_targets=[self.watched], scan_demo=True, scan_interval_minutes=0, log_level="ERROR",
        )
        self.app = create_app(self.config, start_services=False)
        self.ctx = self.app.extensions["console"]
        self.client = self.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def csrf(self, path="/login"):
        html = self.client.get(path).get_data(as_text=True)
        return re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)

    def login(self):
        token = self.csrf()
        r = self.client.post("/login", data={"username": "admin", "password": PASSWORD, "csrf_token": token})
        self.assertEqual(r.status_code, 302)
        return self.csrf("/")


class AuthTests(ConsoleTestCase):
    def test_pages_and_api_require_login(self):
        self.assertEqual(self.client.get("/").status_code, 302)
        self.assertEqual(self.client.get("/api/overview").status_code, 401)
        self.assertEqual(self.client.get("/stream").status_code, 401)

    def test_wrong_password_and_lockout(self):
        for _ in range(5):
            token = self.csrf()
            r = self.client.post("/login", data={"username": "admin", "password": "nope", "csrf_token": token})
            self.assertEqual(r.status_code, 401)
        token = self.csrf()
        r = self.client.post("/login", data={"username": "admin", "password": PASSWORD, "csrf_token": token})
        self.assertIn(b"Too many failed attempts", r.data)

    def test_post_without_csrf_is_rejected(self):
        self.login()
        self.assertEqual(self.client.post("/api/network/scan").status_code, 400)

    def test_open_redirect_blocked(self):
        token = self.csrf()
        r = self.client.post("/login?next=//evil.example", data={
            "username": "admin", "password": PASSWORD, "csrf_token": token})
        self.assertEqual(r.headers["Location"], "/")

    def test_short_password_refused(self):
        with self.assertRaises(RuntimeError):
            create_app(Config(admin_password="short", data_dir=self.tmp, fim_targets=[self.watched]),
                       start_services=False)


class MonitoringTests(ConsoleTestCase):
    def test_integrity_change_creates_alert(self):
        token = self.login()
        with open(self.file, "w") as fh:
            fh.write("tampered")
        r = self.client.post("/api/integrity/check", headers={"X-CSRF-Token": token})
        self.assertEqual(r.get_json()["changes"], 1)
        overview = self.client.get("/api/overview").get_json()
        self.assertEqual(overview["integrity"]["unacknowledged"], 1)
        self.assertEqual(overview["recent_events"][0]["kind"], "MODIFIED")

        r = self.client.post("/api/events/ack", json={"source": "integrity"}, headers={"X-CSRF-Token": token})
        self.assertEqual(r.get_json()["acknowledged"], 1)
        self.assertEqual(self.client.get("/api/overview").get_json()["integrity"]["unacknowledged"], 0)

    def test_offline_changes_detected_after_restart(self):
        with open(self.file, "w") as fh:
            fh.write("changed while console was down")
        app2 = create_app(self.config, start_services=False)
        self.assertEqual(app2.extensions["console"]["integrity"].check(), 1)

    def test_demo_scan_records_devices_and_new_device_alerts(self):
        network = self.ctx["network"]
        network.scan("manual")
        data = network.summary()
        self.assertGreaterEqual(len(data["devices"]), 1)
        self.assertEqual(data["scans"][0]["status"], "completed")
        kinds = {e["kind"] for e in self.ctx["db"].events("network")}
        self.assertEqual(kinds, {"DEVICE_DISCOVERED"})  # first scan = inventory, not alerts

    def test_failed_scan_is_recorded(self):
        self.config.scan_demo = False
        self.config.scan_target = "not-a-network"
        self.ctx["network"].scan("manual")
        scan = self.ctx["db"].scans()[0]
        self.assertEqual(scan["status"], "failed")
        self.assertEqual(self.ctx["db"].events("network")[0]["kind"], "SCAN_FAILED")

    def test_pages_render(self):
        self.login()
        for path in ["/", "/integrity", "/network", "/events"]:
            self.assertEqual(self.client.get(path).status_code, 200, path)
        for path in ["/api/overview", "/api/integrity", "/api/network", "/api/events?source=network"]:
            self.assertEqual(self.client.get(path).status_code, 200, path)
        self.assertEqual(self.client.get("/api/events?source=bogus").status_code, 400)


class ObservabilityTests(ConsoleTestCase):
    def test_healthz(self):
        r = self.client.get("/healthz")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "ok")

    def test_metrics_exposed(self):
        self.ctx["network"].scan("manual")
        body = self.client.get("/metrics").get_data(as_text=True)
        self.assertIn("network_devices_online", body)
        self.assertIn('network_scans_total{status="completed",trigger="manual"} 1.0', body)
        self.assertIn("fim_files_tracked 1.0", body)

    def test_metrics_token(self):
        self.config.metrics_token = "s3cret"
        self.assertEqual(self.client.get("/metrics").status_code, 401)
        r = self.client.get("/metrics", headers={"Authorization": "Bearer s3cret"})
        self.assertEqual(r.status_code, 200)


if __name__ == "__main__":
    unittest.main()
