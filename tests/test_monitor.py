"""Tests for scripts/monitor.py (no network)."""

from __future__ import annotations

import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

from helpers import FakeController, make_client

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import monitor  # noqa: E402


def controller(cpu=40.0, state=1, events=(), clients=("aa:aa:aa:aa:aa:01",)):
    fc = FakeController()
    fc.on("GET", "stat/health", [{"subsystem": "wan", "status": "ok"},
                                 {"subsystem": "www", "status": "ok"}])
    fc.on("GET", "stat/device", [{"mac": "D0:00:00:00:00:01", "name": "GW", "state": state,
                                  "temperatures": [{"type": "cpu", "value": cpu}]}])
    fc.on("POST", "system-log/all", {"data": list(events), "total_page_count": 1},
          envelope=False)
    fc.on("GET", "stat/alluser", [{"mac": m, "name": m[-2:]} for m in clients])
    return fc


class MonitorTests(unittest.TestCase):
    def run_once(self, fc, state):

        mon = monitor.Monitor(make_client(fc), state, now_ms=2_000)
        mon.run()
        return [a[1] for a in mon.alerts]

    def test_conditions_reported_once_and_on_recovery(self):
        state = {"last_event_ts": 1_000}
        self.assertEqual(self.run_once(controller(), state), [])
        down = self.run_once(controller(state=0, cpu=90), state)
        self.assertIn("Device offline: GW", down)
        self.assertTrue(any("temperature high" in t for t in down))
        self.assertEqual(self.run_once(controller(state=0, cpu=90), state), [])
        up = self.run_once(controller(), state)
        self.assertIn("Device online again: GW", up)

    def test_new_events_and_unexpected_admin_ip(self):
        events = [
            {"timestamp": 1_500, "key": "THREAT_BLOCKED_V3", "severity": "HIGH",
             "parameters": {"SRC_IP": "1.2.3.4", "DST_IP": "10.0.0.5"}},
            {"timestamp": 1_400, "key": "ADMIN_ACCESS",
             "parameters": {"IP": "10.0.0.9", "ADMIN": "x"}},
            {"timestamp": 1_300, "key": "ADMIN_ACCESS",
             "parameters": {"IP": "10.0.0.2", "ADMIN": "x"}},
            {"timestamp": 900, "key": "THREAT_BLOCKED_V3", "parameters": {}},  # already seen
        ]
        state = {"last_event_ts": 1_000, "known_clients": ["aa:aa:aa:aa:aa:01"]}
        with mock.patch.dict(os.environ, {"MONITOR_ADMIN_IPS": "10.0.0.2"}):
            alerts = self.run_once(controller(events=events), state)
        self.assertEqual(sum("IPS" in a for a in alerts), 1)
        self.assertEqual(alerts.count("Admin login from unexpected IP"), 1)
        self.assertEqual(state["last_event_ts"], 1_500)

    def test_new_client(self):
        state = {"last_event_ts": 1_000, "known_clients": ["aa:aa:aa:aa:aa:01"]}
        alerts = self.run_once(
            controller(clients=("aa:aa:aa:aa:aa:01", "bb:bb:bb:bb:bb:02")), state)
        self.assertEqual(alerts, ["New device on the network"])


    def test_daily_report(self):
        fc = controller(cpu=90, events=[
            {"timestamp": 86_400_000 + 5_000, "key": "THREAT_BLOCKED_V3", "severity": "HIGH",
             "parameters": {"SRC_IP": "1.2.3.4", "DST_IP": "10.0.0.5"}}])
        fc.on("GET", "stat/sta", [{"network": "LAN"}, {"network": "LAN"}, {"network": "IoT"}])
        subject, body, problems = monitor.build_report(make_client(fc), now_ms=86_400_000 + 10_000)
        self.assertEqual(problems, 1)
        self.assertIn("1 problem(s)", subject)
        self.assertIn("temperature 90", body)
        self.assertIn("LAN: 2", body)
        self.assertIn("IPS threats blocked: 1", body)

    @staticmethod
    def make_pihole(d: str, now: float) -> str:
        import sqlite3
        os.makedirs(d, exist_ok=True)
        ftl = sqlite3.connect(f"{d}/pihole-FTL.db")
        ftl.execute("CREATE TABLE queries (timestamp REAL, status INT, domain TEXT, "
                    "client TEXT, additional_info TEXT)")
        ftl.executemany("INSERT INTO queries VALUES (?,?,?,?,?)", [
            (now - 60, 2, "ok.example", "10.0.0.5", None),         # forwarded
            (now - 60, 1, "ads.example", "10.0.0.5", None),        # ad list
            (now - 50, 1, "phish.example", "10.0.0.7", None),      # threat list
            (now - 40, 1, "phish.example", "10.0.0.7", None),
            (now - 30, 7, "adult.example", "10.0.0.5", None),      # upstream filter
            (now - 20, 1, "ads.example", "127.0.0.1", None),       # the host itself
            (now - 90_000, 1, "phish.example", "10.0.0.5", None),  # older than 24 h
        ])
        ftl.commit(); ftl.close()
        g = sqlite3.connect(f"{d}/gravity.db")
        g.execute("CREATE TABLE adlist (id INT, address TEXT)")
        g.execute("CREATE TABLE gravity (domain TEXT, adlist_id INT)")
        g.executemany("INSERT INTO adlist VALUES (?,?)",
                      [(1, "https://ads.example/hosts"), (2, "https://hole.cert.pl/x")])
        g.executemany("INSERT INTO gravity VALUES (?,?)",
                      [("ads.example", 1), ("phish.example", 2)])
        g.commit(); g.close()
        return f"{d}/pihole-FTL.db"

    def pihole_report(self, env_value: str, now: float) -> tuple[str, list[str]]:
        fc = controller()
        fc.on("GET", "stat/sta", [{"ip": "10.0.0.7", "name": "Laptop"}])
        problems: list[str] = []
        with mock.patch.dict(os.environ, {"PIHOLE_FTL_DB": env_value}):
            lines = monitor.pihole_section(make_client(fc), now, problems)
        return "\n".join(lines), problems

    def test_report_pihole_section(self):
        import tempfile
        now = 200_000.0
        with tempfile.TemporaryDirectory() as tmp:
            body, problems = self.pihole_report(self.make_pihole(f"{tmp}/a", now), now)
        self.assertIn("queries: 5, blocked: 4", body)
        self.assertIn("Laptop (10.0.0.7) -> phish.example  2x", body)
        self.assertIn("blocked by the upstream DNS filter: 1", body)
        self.assertEqual(problems, ["1 threat-list DNS hit(s)"])

    def test_report_two_piholes_and_missing_one(self):
        import tempfile
        now = 200_000.0
        with tempfile.TemporaryDirectory() as tmp:
            a, b = self.make_pihole(f"{tmp}/a", now), self.make_pihole(f"{tmp}/b", now)
            body, problems = self.pihole_report(f"one={a},two={b},gone={tmp}/x/pihole-FTL.db", now)
        self.assertIn("queries: 10, blocked: 8", body)
        self.assertIn("[one 5, two 5]", body)
        self.assertIn("Laptop (10.0.0.7) -> phish.example  4x", body)
        self.assertIn("gone: unavailable", body)
        self.assertEqual(problems, ["Pi-hole statistics unavailable (gone)",
                                    "1 threat-list DNS hit(s)"])

    def test_report_prometheus_section(self):
        answers = {
            "wan_receive_bytes_total": [({}, 50e9)],
            "wan_transmit_bytes_total": [({}, 5e9)],
            "wan_receive_rate_bytes[": [({}, 37.5e6)],
            "count_over_time((sum(unpoller_device_wan": [({}, 90)],
            "client_transmit_bytes": [({"mac": "m1", "name": "PC"}, 20e9)],
            "client_receive_bytes": [({"mac": "m1", "name": "PC"}, 1e9)],
            "radio_signal_db": [({"mac": "m2", "name": "Vacuum", "ap_name": "AP"}, -80)],
            "client_transmit_packets": [({"mac": "m2"}, 5000)],
            "client_transmit_retries": [({"mac": "m2", "name": "Vacuum"}, 2500)],
            "port_receive_errors": [({"name": "SW", "port_num": "6", "port_name": "Port 6"}, 500)],
            "node_uname_info": [({"instance": "n", "nodename": "srv"}, 1)],
            "node_boot_time": [({"instance": "n"}, 7200)],
            "node_filesystem": [({"instance": "n", "mountpoint": "/"}, 91)],
            "node_hwmon": [({"instance": "n", "chip_name": "k10temp"}, 55)],
            "count_over_time((up == 0)": [],
            "up": [({"job": "unpoller"}, 1)],
        }

        def fake(query):
            return next((v for k, v in answers.items() if k in query), [])

        problems: list[str] = []
        body = "\n".join(monitor.prometheus_section(fake, {"xput_down": 300}, problems))
        self.assertIn("internet: down 50.0 GB, up 5.0 GB; peak 300", body)
        self.assertIn("PC  21.0 GB (down 20.0 GB, up 1.0 GB)", body)
        self.assertIn("Vacuum  -80 dBm on AP", body)
        self.assertIn("Vacuum  0.5 retries per sent packet", body)
        self.assertIn("SW port 6: 500 errors", body)
        self.assertIn("/ 91% <-- almost full", body)
        self.assertIn("data collection: all sources up", body)
        self.assertEqual(problems, ["internet link saturated for 90 min", "SW port 6: 500 errors",
                                    "srv disk / 91% full"])

    def test_report_html(self):
        body = ("Problems: SW offline\n\nAT A GLANCE\n  internet: OK\n  UniFi devices: 1 of 2"
                " online  <-- check\n\nDEVICES\n  SW: OFFLINE  <-- check\n  most traffic:\n"
                "    PC <x>  2.0 GB\n  charts: http://10.0.0.2:3000")
        out = monitor.report_html("UniFi daily report: 1 problem(s)", body)
        self.assertIn("<li>SW offline</li>", out)
        self.assertIn(">1 of 2 online</div>", out)
        self.assertIn("#fff5f5", out)                      # flagged tile
        self.assertIn("PC &lt;x&gt;", out)                 # escaped
        self.assertIn('<a href="http://10.0.0.2:3000"', out)
        self.assertNotIn("<--", out)

    def test_backup_line(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            f = f"{tmp}/st.json"
            problems: list[str] = []
            open(f, "w").write('{"time": 1000, "ok": true, "error": "", "sizes": {"a": 2048}}')
            self.assertEqual(monitor.backup_line(f, 1000 + 3600, problems), "backup: OK 1 h ago (a 2 KB)")
            self.assertIn("<-- check", monitor.backup_line(f, 1000 + 30 * 3600, problems))
            open(f, "w").write('{"time": 1000, "ok": false, "error": "rsync"}')
            self.assertIn("FAILED", monitor.backup_line(f, 2000, problems))
            self.assertIn("status unknown", monitor.backup_line(f"{tmp}/none", 0, problems))
        self.assertEqual(problems, ["last backup 30 h ago", "backup failed: rsync",
                                    "backup status unknown"])

class RobustnessTests(unittest.TestCase):
    def test_controller_outage_alerts_once_and_recovers(self):
        state: dict = {}
        sent = [monitor.controller_down(state, "unreachable")
                for _ in range(monitor.CONTROLLER_DOWN_AFTER + 3)]
        self.assertEqual(sum(len(a) for a in sent), 1)
        self.assertEqual(sent[monitor.CONTROLLER_DOWN_AFTER - 1][0][1],
                         "UniFi controller unreachable")
        up = monitor.controller_up(state)
        self.assertEqual([a[1] for a in up], ["UniFi controller reachable again"])
        self.assertEqual(monitor.controller_up(state), [])
        # a short blip does not alert in either direction
        monitor.controller_down(state, "x")
        self.assertEqual(monitor.controller_up(state), [])

    def test_corrupt_state_is_set_aside(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "st.json"
            p.write_text('{"known_clients": [')  # truncated by a power cut
            with mock.patch("sys.stderr"):
                self.assertEqual(monitor.load_state(p), {})
            self.assertFalse(p.exists())
            monitor.save_state(p, {"a": 1})
            self.assertEqual(monitor.load_state(p), {"a": 1})
            self.assertEqual(oct(p.stat().st_mode & 0o777), "0o600")

    def test_ntfy_failure_is_not_fatal_and_bursts_are_batched(self):
        calls = []

        def fake_urlopen(req, timeout):
            calls.append(json.loads(req.data))
            raise monitor.urllib.error.URLError("rate limited")

        alerts = [("high", f"IPS {i}", "x") for i in range(30)]
        env = {"NTFY_URL": "https://ntfy.example/topic"}
        with mock.patch.dict(os.environ, env, clear=False), \
                mock.patch.object(monitor.urllib.request, "urlopen", fake_urlopen), \
                mock.patch("sys.stderr"):
            os.environ.pop("SMTP_HOST", None)
            os.environ.pop("SENDMAIL_CMD", None)
            monitor.send(alerts, dry_run=False)  # must not raise
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["title"], "UniFi: 30 alerts")

    def test_monitor_user_login_from_foreign_ip_is_reported(self):
        events = [{"timestamp": 1_500, "key": "ADMIN_ACCESS",
                   "parameters": {"IP": "203.0.113.9", "ADMIN": "monitor"}}]
        state = {"last_event_ts": 1_000, "known_clients": ["aa:aa:aa:aa:aa:01"]}
        env = {"MONITOR_ADMIN_IPS": "10.0.0.2", "UNIFI_USERNAME": "monitor",
               "MONITOR_SELF_IPS": "10.0.0.7"}
        monitor._self_ips.cache_clear()
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(monitor.socket, "socket", side_effect=OSError):
            mon = monitor.Monitor(make_client(controller(events=events)), state, now_ms=2_000)
            mon.run()
            self.assertIn("Admin login from unexpected IP", [a[1] for a in mon.alerts])
            events[0]["parameters"]["IP"] = "10.0.0.7"  # its own address: quiet
            state["last_event_ts"] = 1_000
            mon = monitor.Monitor(make_client(controller(events=events)), state, now_ms=2_000)
            mon.run()
            self.assertEqual(mon.alerts, [])
        monitor._self_ips.cache_clear()

    def test_event_backlog_overflow_is_reported(self):
        events = [{"timestamp": 5_000 - i, "key": "TRAFFIC_BLOCKED"} for i in range(100)]
        fc = controller()
        fc.on("POST", "system-log/all", {"data": events, "total_page_count": 99},
              envelope=False)
        state = {"last_event_ts": 1_000, "known_clients": ["aa:aa:aa:aa:aa:01"]}
        mon = monitor.Monitor(make_client(fc), state, now_ms=6_000)
        mon.run()
        self.assertIn("Monitor skipped part of the event log", [a[1] for a in mon.alerts])

    def test_email_subject_is_single_line(self):
        self.assertEqual(monitor._header("IPS:\r\nBcc: x@y"), "IPS: Bcc: x@y")


if __name__ == "__main__":
    unittest.main()
