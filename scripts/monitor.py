#!/usr/bin/env python3
"""Read-only UniFi monitor: sends push (ntfy) and/or email alerts on changes.

Run it every few minutes from cron or a systemd timer on an always-on host. It only
reads from the controller (GET, plus the read-only system-log POST) and keeps its
own state in a small JSON file, so each problem is reported once when it starts
and once when it clears.

Checks:
  - internet (WAN / www subsystems) down or back
  - UniFi devices going offline / back online
  - gateway temperature outside MONITOR_TEMP_MIN..MONITOR_TEMP_MAX (°C)
  - site-to-site VPN tunnels dropping / reconnecting
  - new IPS threats, honeypot hits, admin logins from unexpected IPs
  - clients never seen before joining the network

Configuration (environment or the skill's .env):
  UDM_HOST                           controller address
  UNIFI_USERNAME, UNIFI_PASSWORD     preferred: a local admin with the View Only role
                                     (UniFi OS does not let View Only admins create API
                                     keys, and a key inherits its creator's full rights)
  UNIFI_API_KEY                      fallback when no username is set
  NTFY_URL                           e.g. https://ntfy.sh/<long-random-topic>
  NTFY_TOKEN                         optional access token for a protected topic
  SENDMAIL_CMD                       e.g. "msmtp -t": send email via a local MTA
  SMTP_HOST, SMTP_PORT (587), SMTP_USER, SMTP_PASSWORD   or direct SMTP (STARTTLS)
  MAIL_FROM, MAIL_TO
  MONITOR_TEMP_MIN (5), MONITOR_TEMP_MAX (75)
  MONITOR_ADMIN_IPS                  comma-separated IPs whose admin logins are expected
  MONITOR_SELF_IPS                   extra IPs of this host (its own logins); auto-detected
  MONITOR_IGNORE_DEVICES             comma-separated device MACs to skip (e.g. retired)
  MONITOR_STATE                      state file (default ~/.local/state/udm-monitor.json)
  PIHOLE_FTL_DB                      optional: add a Pi-hole section to --report, read from
                                     this pihole-FTL.db (e.g. /etc/pihole/pihole-FTL.db)
  PIHOLE_GRAVITY_DB                  gravity.db (default: next to PIHOLE_FTL_DB)
  PIHOLE_THREAT_LISTS                blocklist URL substrings whose hits are reported as
                                     problems (default: hole.cert.pl)
  PROMETHEUS_URL                     optional: add a section built from Prometheus data
                                     (UnPoller + node exporter) to --report, e.g.
                                     http://127.0.0.1:9090
  GRAFANA_URL                        optional link printed under that section
  BACKUP_STATUS_FILE                 optional JSON written by the backup job
                                     ({"time", "ok", "error", "sizes"}); stale (> 26 h) or
                                     failed backups are reported as problems

Usage:
  monitor.py            run all checks once
  monitor.py --report   email a daily status report (internet, devices, temperatures,
                        clients, last 24 h of security events); push gets a short summary
  monitor.py --test     send a test notification and exit
  monitor.py --dry-run  print alerts instead of sending them
"""

from __future__ import annotations

import argparse
import functools
import html
import http.client
import json
import os
import shlex
import smtplib
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
import math
import re
import urllib.error
import urllib.parse
import urllib.request
from contextlib import closing
from email.message import EmailMessage
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from udmlib.client import APIError, UDMClient  # noqa: E402
from udmlib.config import ConfigError, Settings, get_api_key, load_dotenv  # noqa: E402

PRIORITY = {"low": "2", "default": "3", "high": "4", "urgent": "5"}
NTFY_MAX_PUSHES = 8  # more alerts in one run are pushed as a single summary
EVENT_PAGES = 5  # 100 events per page; enough for a few minutes between runs


def _csv(name: str) -> set[str]:
    return {v.strip().lower() for v in os.environ.get(name, "").split(",") if v.strip()}


@functools.lru_cache(maxsize=4)
def _self_ips(host: str) -> frozenset[str]:
    """Addresses this machine uses towards the controller (its own logins come from these)."""
    ips = set(_csv("MONITOR_SELF_IPS"))
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((host.split(":")[0], 443))  # no packet is sent for UDP connect
            ips.add(s.getsockname()[0])
    except OSError:
        pass
    return frozenset(ips)


def _header(text: str) -> str:
    """One-line value for an email header (controller text may contain newlines)."""
    return " ".join(str(text).split())[:200]


def _num(v: Any, default: Any = 0.0) -> Any:
    """float(v), or default for None / non-numeric values from the controller."""
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def _param(event: dict, key: str) -> Any:
    v = (event.get("parameters") or {}).get(key)
    return (v.get("name") or v.get("id")) if isinstance(v, dict) else v


class Monitor:
    def __init__(self, client: UDMClient, state: dict, now_ms: int):
        self.c = client
        self.state = state
        self.now_ms = now_ms
        self.alerts: list[tuple[str, str, str]] = []  # (priority, title, body)

    def alert(self, priority: str, title: str, body: str = "") -> None:
        self.alerts.append((priority, title, body))

    def flag(self, key: str, bad: bool, title_bad: str, title_ok: str,
             body: str = "", priority: str = "high") -> None:
        """Report a condition once when it starts and once when it clears."""
        flags = self.state.setdefault("flags", {})
        was = flags.get(key, False)
        if bad and not was:
            self.alert(priority, title_bad, body)
        elif was and not bad:
            self.alert("default", title_ok, body)
        flags[key] = bad

    # ── checks ──────────────────────────────────────────────────────────────

    def check_health(self) -> None:
        for s in self.c.get(self.c.legacy("stat/health")):
            sub = s.get("subsystem")
            if sub in ("wan", "www"):
                st = s.get("status")
                self.flag(f"health:{sub}", st not in ("ok", None),
                          f"Internet: {sub.upper()} status {st}",
                          f"Internet: {sub.upper()} back to ok", priority="urgent")
            elif sub == "vpn" and s.get("site_to_site_enabled"):
                active = s.get("site_to_site_num_active", 0)
                prev = self.state.get("s2s_active")
                if prev is not None and active < prev:
                    self.alert("high", "Site-to-site VPN tunnel down",
                               f"active tunnels {prev} -> {active}")
                elif prev is not None and active > prev:
                    self.alert("default", "Site-to-site VPN tunnel up",
                               f"active tunnels {prev} -> {active}")
                self.state["s2s_active"] = active

    def check_devices(self) -> None:
        ignore = _csv("MONITOR_IGNORE_DEVICES")
        tmin = float(os.environ.get("MONITOR_TEMP_MIN", "5"))
        tmax = float(os.environ.get("MONITOR_TEMP_MAX", "75"))
        for d in self.c.get(self.c.legacy("stat/device")):
            mac = (d.get("mac") or "").lower()
            if mac in ignore:
                continue
            name = d.get("name") or d.get("model") or mac
            self.flag(f"dev:{mac}", d.get("state") != 1,
                      f"Device offline: {name}", f"Device online again: {name}")
            for t in d.get("temperatures") or []:
                if t.get("type") != "cpu" or t.get("value") is None:
                    continue
                v = float(t["value"])
                self.flag(f"temp:{mac}:low", v < tmin,
                          f"{name}: temperature low ({v:.0f} °C)",
                          f"{name}: temperature back to normal ({v:.0f} °C)",
                          body=f"threshold {tmin:.0f} °C")
                self.flag(f"temp:{mac}:high", v > tmax,
                          f"{name}: temperature high ({v:.0f} °C)",
                          f"{name}: temperature back to normal ({v:.0f} °C)",
                          body=f"threshold {tmax:.0f} °C", priority="urgent")

    def check_events(self) -> None:
        since = self.state.get("last_event_ts", self.now_ms)
        admin_ips = _csv("MONITOR_ADMIN_IPS")
        newest = since
        complete = False
        for page in range(EVENT_PAGES):
            resp = self.c.post(self.c.v2("system-log/all"),
                               {"pageNumber": page, "pageSize": 100},
                               unwrap=False, mutating=False)
            batch = resp.get("data", []) if isinstance(resp, dict) else []
            for e in batch:
                ts = e.get("timestamp", 0)
                if ts <= since:
                    continue
                newest = max(newest, ts)
                self._event(e, admin_ips)
            if not batch or batch[-1].get("timestamp", 0) <= since:
                complete = True
                break
            if page + 1 >= resp.get("total_page_count", 0):
                complete = True
                break
        if not complete:  # backlog larger than we read: say so instead of silently skipping
            self.alert("default", "Monitor skipped part of the event log",
                       f"more than {EVENT_PAGES * 100} events since the last run "
                       f"(controller outage?); check the UniFi event log for older ones")
        self.state["last_event_ts"] = newest

    def _event(self, e: dict, admin_ips: set[str]) -> None:
        key = e.get("key") or ""
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(e.get("timestamp", 0) / 1000))
        if key.startswith("THREAT_") or "HONEYPOT" in key:
            src, dst = _param(e, "SRC_IP"), _param(e, "DST_IP")
            self.alert("high", f"IPS: {e.get('title_raw') or key}",
                       f"{when} {src} -> {dst} (severity {e.get('severity')})")
        elif key == "ADMIN_ACCESS":
            ip = str(_param(e, "IP") or "")
            if (_param(e, "ADMIN") == os.environ.get("UNIFI_USERNAME")
                    and (ip.lower() in admin_ips or ip.lower() in _self_ips(self.c.host))):
                return  # the monitor's own session logins (same account AND our own address)
            if admin_ips and ip.lower() not in admin_ips:
                self.alert("urgent", "Admin login from unexpected IP",
                           f"{when} {_param(e, 'ADMIN')} from {ip} ({_param(e, 'PLATFORM')})")

    def check_new_clients(self) -> None:
        known = self.state.get("known_clients")
        clients = self.c.get(self.c.legacy("stat/alluser"))
        macs = {(c.get("mac") or "").lower(): c for c in clients if c.get("mac")}
        if known is not None:
            for mac in sorted(set(macs) - set(known)):
                c = macs[mac]
                self.alert("default", "New device on the network",
                           f"{c.get('name') or c.get('hostname') or '?'} {mac} "
                           f"{c.get('oui') or ''} ip {c.get('last_ip') or c.get('ip') or '?'}")
        self.state["known_clients"] = sorted(set(macs) | set(known or []))

    def run(self) -> None:
        for check in (self.check_health, self.check_devices,
                      self.check_events, self.check_new_clients):
            try:
                check()
            except APIError as e:
                self.flag(f"err:{check.__name__}", True,
                          f"Monitor cannot read controller ({check.__name__})", "",
                          body=str(e)[:300])
                continue
            self.state.setdefault("flags", {})[f"err:{check.__name__}"] = False


# ── session login (View Only admin) ────────────────────────────────────────

def _login(host: str, user: str, password: str, timeout: float) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # UniFi OS ships a self-signed certificate
    req = urllib.request.Request(
        f"https://{host}/api/auth/login", method="POST",
        data=json.dumps({"username": user, "password": password,
                         "rememberMe": True}).encode(),
        headers={"Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            cookies = [c.split(";", 1)[0] for c in resp.headers.get_all("Set-Cookie") or []]
            csrf = resp.headers.get("X-Updated-CSRF-Token") or resp.headers.get("X-CSRF-Token")
    except urllib.error.HTTPError as e:
        raise APIError(f"Login as {user!r} failed: HTTP {e.code}", status=e.code) from e
    except urllib.error.URLError as e:
        raise APIError(f"Cannot reach {host}: {e.reason}") from e
    token = next((c for c in cookies if c.startswith("TOKEN=")), None)
    if not token:
        raise APIError(f"Login as {user!r} returned no session cookie")
    return {"cookie": token, "csrf": csrf or ""}


def make_client(settings: Settings, state: dict) -> UDMClient:
    user = os.environ.get("UNIFI_USERNAME")
    if not user:
        return UDMClient(settings.host, get_api_key(), settings.site, settings.timeout)
    client = UDMClient(settings.host, "", settings.site, settings.timeout)
    client.headers.pop("X-API-Key", None)

    def use(session: dict) -> None:
        client.headers["Cookie"] = session["cookie"]
        if session.get("csrf"):
            client.headers["X-CSRF-Token"] = session["csrf"]

    session = state.get("session")
    if session:  # reuse the stored session so every run is not a new admin login
        use(session)
        try:
            client.get(client.legacy("stat/health"))
            return client
        except APIError as e:
            if e.status not in (401, 403):
                raise
    password = os.environ.get("UNIFI_PASSWORD")
    if not password:
        raise ConfigError("UNIFI_USERNAME is set but UNIFI_PASSWORD is missing")
    state["session"] = _login(settings.host, user, password, settings.timeout)
    use(state["session"])
    return client


# ── daily report ────────────────────────────────────────────────────────────

def _dur(seconds: Any) -> str:
    try:
        s = int(seconds)
    except (TypeError, ValueError):
        return "?"
    d, s = divmod(s, 86400)
    return f"{d}d {s // 3600}h" if d else f"{s // 3600}h {s % 3600 // 60}m"


# Pi-hole v6 FTL query status codes
PH_BLOCKED = (1, 4, 5, 6, 7, 8, 9, 10, 11, 15, 16, 18)
PH_GRAVITY = (1, 9)             # matched a downloaded blocklist (9: via CNAME)
PH_UPSTREAM = (6, 7, 8, 18)     # blocked by the upstream resolver (e.g. Cloudflare 1.1.1.3)
PH_LOCAL = ("127.0.0.1", "::1")


def _sqlite_ro(path: str) -> sqlite3.Connection:
    if not Path(path).is_file():
        raise OSError(f"{path} not found")
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)


def _pihole_read(ftl_path: str, grav_path: str, since: float, threat_marks: list[str]
                 ) -> tuple[int, int, list[tuple], set[str]]:
    """One Pi-hole: (queries, blocked, blocked rows, domains found on threat lists)."""
    ph = ",".join("?" * len(PH_BLOCKED))
    local = ",".join("?" * len(PH_LOCAL))
    with closing(_sqlite_ro(ftl_path)) as db:
        total, blocked = db.execute(
            f"SELECT count(*), sum(status IN ({ph})) FROM queries "
            f"WHERE timestamp >= ? AND client NOT IN ({local})",
            (*PH_BLOCKED, since, *PH_LOCAL)).fetchone()
        rows = db.execute(
            f"SELECT client, status, CASE WHEN status = 9 AND additional_info IS NOT NULL "
            f"THEN additional_info ELSE domain END, count(*), max(timestamp) FROM queries "
            f"WHERE timestamp >= ? AND status IN ({ph}) AND client NOT IN ({local}) "
            f"GROUP BY 1, 2, 3",
            (since, *PH_BLOCKED, *PH_LOCAL)).fetchall()
    bad: set[str] = set()
    gravity_domains = {r[2] for r in rows if r[1] in PH_GRAVITY}
    if threat_marks and gravity_domains:
        with closing(_sqlite_ro(grav_path)) as g:
            ids = [i for i, url in g.execute("SELECT id, address FROM adlist")
                   if any(m in url for m in threat_marks)]
            if ids:
                q = (f"SELECT 1 FROM gravity WHERE domain = ? AND adlist_id IN "
                     f"({','.join('?' * len(ids))}) LIMIT 1")
                bad = {d for d in gravity_domains if g.execute(q, (d, *ids)).fetchone()}
    return total or 0, blocked or 0, rows, bad


def pihole_section(c: UDMClient, now_s: float, problems: list[str],
                   glance: list[str] | None = None) -> list[str]:
    """Report lines from the Pi-hole query database (read-only).

    PIHOLE_FTL_DB          pihole-FTL.db (the user needs read access, e.g. group pihole);
                           several Pi-holes: comma-separated, optionally name=path
    PIHOLE_GRAVITY_DB      gravity.db (default: next to each pihole-FTL.db)
    PIHOLE_THREAT_LISTS    comma-separated substrings of blocklist URLs whose hits count
                           as security problems (default: hole.cert.pl)
    """
    threat_marks = [m.strip() for m in
                    os.environ.get("PIHOLE_THREAT_LISTS", "hole.cert.pl").split(",") if m.strip()]
    since = now_s - 86400
    sources = []  # (label, ftl path, gravity path)
    entries = [e.strip() for e in os.environ["PIHOLE_FTL_DB"].split(",") if e.strip()]
    for e in entries:
        label, _, path = e.rpartition("=")
        grav = (os.environ.get("PIHOLE_GRAVITY_DB") if len(entries) == 1 else None) \
            or str(Path(path).with_name("gravity.db"))
        sources.append((label or path, path, grav))

    names: dict[str, str] = {}  # IP -> UniFi client name
    for u in c.get(c.legacy("stat/alluser")):
        if u.get("last_ip") and (u.get("name") or u.get("hostname")):
            names.setdefault(u["last_ip"], u.get("name") or u["hostname"])
    for s in c.get(c.legacy("stat/sta")):  # current leases win over history
        if s.get("ip") and (s.get("name") or s.get("hostname")):
            names[s["ip"]] = s.get("name") or s["hostname"]

    def who(ip: str) -> str:
        return f"{names[ip]} ({ip})" if ip in names else ip

    out: list[str] = []
    total = blocked = 0
    per_source: list[str] = []
    merged: dict[tuple[str, int, str], list] = {}  # (client, status, domain) -> [count, last]
    bad: set[str] = set()
    for label, ftl_path, grav_path in sources:
        try:
            t, b, rows, threat_domains = _pihole_read(ftl_path, grav_path, since, threat_marks)
        except (OSError, sqlite3.Error) as e:
            out.append(f"  {label}: unavailable ({e})")
            problems.append(f"Pi-hole statistics unavailable ({label})")
            continue
        total, blocked = total + t, blocked + b
        per_source.append(f"{label} {t}")
        bad |= threat_domains
        for ip, st, dom, n, last in rows:
            m = merged.setdefault((ip, st, dom), [0, 0.0])
            m[0] += n
            m[1] = max(m[1], last)
    if not per_source:
        return out
    rows = [(ip, st, dom, n, last) for (ip, st, dom), (n, last) in merged.items()]
    threats = {}
    for ip, st, dom, n, last in rows:
        if st in PH_GRAVITY and dom in bad:
            t_ = threats.setdefault((ip, dom), [0, 0.0])
            t_[0] += n
            t_[1] = max(t_[1], last)
    threats = [(ip, dom, n, last) for (ip, dom), (n, last) in threats.items()]

    out.insert(0, f"  queries: {total}, blocked: {blocked}"
               + (f" ({100 * blocked / total:.1f}%)" if total else "")
               + (f"  [{', '.join(per_source)}]" if len(sources) > 1 else "")
               + "  (without the Pi-hole hosts themselves)")
    if glance is not None and total:
        glance.append(f"Pi-hole: {100 * blocked / total:.0f}% of {total} queries blocked")

    label = ", ".join(m.strip() for m in threat_marks) or "threat lists"
    if threats:
        out.append(f"  THREAT LIST HITS ({label}) - phishing/scam domains, check these devices:")
        for ip, dom, n, last in sorted(threats, key=lambda t: -t[3]):
            out.append(f"    {who(ip)} -> {dom}  {n}x, last "
                       f"{time.strftime('%H:%M', time.localtime(last))}")
        problems.append(f"{len(threats)} threat-list DNS hit(s)")
        if glance is not None:
            glance.append(f"DNS threats: {len(threats)} device/domain hit(s)  <-- check")
    else:
        out.append(f"  threat lists ({label}): no hits")

    upstream = sorted((r for r in rows if r[1] in PH_UPSTREAM), key=lambda r: -r[3])
    if upstream:
        out.append(f"  blocked by the upstream DNS filter: {sum(r[3] for r in upstream)}")
        out += [f"    {who(r[0])} -> {r[2]}  {r[3]}x" for r in upstream[:5]]

    per_domain: dict[str, int] = {}
    per_client: dict[str, int] = {}
    for ip, _st, dom, n, _last in rows:
        per_domain[dom] = per_domain.get(dom, 0) + n
        per_client[ip] = per_client.get(ip, 0) + n
    if per_domain:
        out.append("  most blocked domains:")
        out += [f"    {d}  {n}" for d, n in sorted(per_domain.items(), key=lambda x: -x[1])[:5]]
        out.append("  devices with most blocked queries:")
        out += [f"    {who(ip)}  {n}" for ip, n in sorted(per_client.items(), key=lambda x: -x[1])[:5]]
    return out


# ── Prometheus (UnPoller + node exporter) ───────────────────────────────────

PROM_WINDOW = "24h"
PROM_SATURATION = 0.8          # WAN download above this share of the last speed test
PROM_SATURATION_MIN = 60       # ... for more minutes than this is a problem
PROM_WEAK_SIGNAL = -75         # dBm, 24 h average
PROM_RETRY_RATIO = 0.2         # Wi-Fi retries / sent packets
PROM_PORT_ERRORS = 100         # switch port errors in 24 h that count as a problem
PROM_DISK_MAX = 85             # % used
PROM_TEMP_MAX = 80             # °C, highest sensor reading in 24 h

Query = Any  # callable(str) -> list[tuple[dict, float]]


def prom_query(base: str, query: str, timeout: float = 15.0) -> list[tuple[dict, float]]:
    """Run an instant PromQL query; return (labels, value) pairs, NaN dropped."""
    url = base.rstrip("/") + "/api/v1/query?" + urllib.parse.urlencode({"query": query})
    with urllib.request.urlopen(url, timeout=timeout) as r:
        data = json.load(r)
    if data.get("status") != "success":
        raise OSError(f"Prometheus: {data.get('error', 'query failed')}")
    out = []
    for item in data["data"]["result"]:
        v = float(item["value"][1])
        if not math.isnan(v):
            out.append((item["metric"], v))
    return out


def _gb(n: float) -> str:
    return f"{n / 1e9:.1f} GB" if n >= 1e8 else f"{n / 1e6:.0f} MB"


def _one(q: Query, query: str) -> float | None:
    r = q(query)
    return r[0][1] if r else None


def prometheus_section(q: Query, www: dict, problems: list[str],
                       glance: list[str] | None = None) -> list[str]:
    w = PROM_WINDOW
    out: list[str] = []

    # 1. internet
    down = _one(q, f"sum(increase(unpoller_device_wan_receive_bytes_total[{w}]))")
    up = _one(q, f"sum(increase(unpoller_device_wan_transmit_bytes_total[{w}]))")
    pk_d = _one(q, f"max(max_over_time(unpoller_device_wan_receive_rate_bytes[{w}]))")
    pk_u = _one(q, f"max(max_over_time(unpoller_device_wan_transmit_rate_bytes[{w}]))")
    if down is not None:
        line = f"  internet: down {_gb(down)}, up {_gb(up or 0)}"
        if pk_d is not None:
            line += f"; peak {pk_d * 8 / 1e6:.0f} / {(pk_u or 0) * 8 / 1e6:.0f} Mbps"
        out.append(line)
        if glance is not None:
            glance.append(f"traffic: {_gb(down)} down / {_gb(up or 0)} up")
    try:
        plan = float(www.get("xput_down") or 0)
    except (TypeError, ValueError):
        plan = 0.0
    if plan > 0:
        thr = plan * 1e6 * PROM_SATURATION / 8
        busy = _one(q, f"sum(count_over_time((sum(unpoller_device_wan_receive_rate_bytes)"
                       f" > {thr:.0f})[{w}:1m]))") or 0
        if busy:
            out.append(f"  download above {PROM_SATURATION:.0%} of the speed test "
                       f"({plan:.0f} Mbps) for {busy:.0f} min")
        if busy > PROM_SATURATION_MIN:
            problems.append(f"internet link saturated for {busy:.0f} min")

    # 2. top clients (UniFi counts from the AP/switch side: transmit = client download)
    traffic: dict[str, list] = {}
    for key, idx in (("transmit", 1), ("receive", 2)):
        for m, v in q(f"sum by (mac, name) (increase(unpoller_client_{key}_bytes_total[{w}]))"):
            t = traffic.setdefault(m.get("mac", "?"), [m.get("name") or m.get("mac"), 0.0, 0.0])
            t[idx] += v
    top = sorted(traffic.values(), key=lambda t: -(t[1] + t[2]))[:5]
    if top:
        out.append("  most traffic:")
        out += [f"    {n}  {_gb(d + u)} (down {_gb(d)}, up {_gb(u)})" for n, d, u in top]

    # 3. Wi-Fi
    util: dict[tuple, list] = {}
    for fn, idx in (("avg", 0), ("max", 1)):
        for m, v in q(f"{fn}_over_time(unpoller_device_radio_channel_utilization_total_ratio[{w}])"):
            util.setdefault((m.get("name") or "?", m.get("band") or m.get("radio") or "?"),
                             [0.0, 0.0])[idx] = v
    if util:
        out.append("  Wi-Fi channel use (avg / max): " + ", ".join(
            f"{ap} {band} GHz {a:.0%} / {mx:.0%}" for (ap, band), (a, mx) in sorted(util.items())))
    weak = [(m, v) for m, v in q(f"avg by (mac, name, ap_name) "
                                 f"(avg_over_time(unpoller_client_radio_signal_db[{w}]))")
            if v < PROM_WEAK_SIGNAL]
    if weak:
        out.append(f"  weak Wi-Fi signal (24 h avg below {PROM_WEAK_SIGNAL} dBm):")
        out += [f"    {m.get('name')}  {v:.0f} dBm on {m.get('ap_name')}"
                for m, v in sorted(weak, key=lambda x: x[1])]
    sent = {m.get("mac"): v for m, v in q(f"sum by (mac) (increase("
                                          f"unpoller_client_transmit_packets_total[{w}]))")}
    retry = []
    for m, v in q(f"sum by (mac, name) (increase(unpoller_client_transmit_retries_total[{w}]))"):
        pk = sent.get(m.get("mac")) or 0
        if pk >= 1000 and v / pk > PROM_RETRY_RATIO:
            retry.append((m.get("name"), v / pk))
    if retry:
        out.append("  many Wi-Fi retransmissions (poor signal or interference):")
        out += [f"    {n}  {r:.1f} retries per sent packet"
                for n, r in sorted(retry, key=lambda x: -x[1])]

    # 4. switch ports
    hw_start = len(problems)
    ports: dict[tuple, list] = {}
    for kind, idx in (("errors", 0), ("dropped", 1)):
        for d in ("receive", "transmit"):
            for m, v in q(f"increase(unpoller_device_port_{d}_{kind}_total[{w}])"):
                key = (m.get("name") or "?", int(_num(m.get("port_num"))), m.get("port_name") or "")
                ports.setdefault(key, [0.0, 0.0])[idx] += v
    bad = [(k, e, dr) for k, (e, dr) in sorted(ports.items()) if e >= 1 or dr >= 1000]
    if bad:
        out.append("  switch ports with errors (bad cable/plug) or many drops:")
        for (dev, num, pname), e, dr in bad:
            label = f"{dev} port {num}" + (f" ({pname})" if pname and pname != f"Port {num}"
                                           else "")
            flag = "  <-- check the cable" if e > PROM_PORT_ERRORS else ""
            out.append(f"    {label}: {e:.0f} errors, {dr:.0f} dropped{flag}")
            if flag:
                problems.append(f"{label}: {e:.0f} errors")
    elif ports:
        out.append("  switch ports: no errors")

    # 5. servers (node exporter)
    names = {m.get("instance"): m.get("nodename") for m, _ in q("node_uname_info")}
    per: dict[str, dict] = {}

    def put(query: str, field: str) -> None:
        for m, v in q(query):
            per.setdefault(m.get("instance"), {})[field] = v

    put("time() - node_boot_time_seconds", "uptime")
    busy5m = '(1 - avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[5m])))'
    put(f"100 * avg_over_time({busy5m}[{w}:5m])", "cpu")
    put(f"100 * max_over_time({busy5m}[{w}:5m])", "cpu_max")
    mem = "(1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)"
    put(f"100 * {mem}", "mem")
    put(f"100 * max_over_time({mem}[{w}:5m])", "mem_max")
    fs = '{fstype=~"ext4|xfs|btrfs|zfs"}'
    disks = q(f"100 * (1 - node_filesystem_avail_bytes{fs} / node_filesystem_size_bytes{fs})")
    temps = q(f"max by (instance, chip_name) (max_over_time(node_hwmon_temp_celsius[{w}])"
              f" * on (instance, chip) group_left (chip_name) node_hwmon_chip_names)")
    for inst, s in sorted(per.items(), key=lambda x: str(x[0])):
        host = names.get(inst) or inst
        out.append(f"  server {host}: up {_dur(s.get('uptime'))}, CPU avg "
                   f"{s.get('cpu', 0):.0f}% / max {s.get('cpu_max', 0):.0f}%, RAM "
                   f"{s.get('mem', 0):.0f}% (max {s.get('mem_max', 0):.0f}%)")
        dl = [(m.get("mountpoint") or "?", v) for m, v in disks if m.get("instance") == inst]
        if dl:
            out.append("    disk used: " + ", ".join(
                f"{mp} {v:.0f}%" + (" <-- almost full" if v > PROM_DISK_MAX else "")
                for mp, v in sorted(dl)))
            problems += [f"{host} disk {mp} {v:.0f}% full" for mp, v in dl if v > PROM_DISK_MAX]
        tl = [(m.get("chip_name") or "?", v) for m, v in temps if m.get("instance") == inst]
        if tl:
            out.append("    highest temperature: " + ", ".join(
                f"{c} {v:.0f} °C" + (" <-- hot" if v > PROM_TEMP_MAX else "")
                for c, v in sorted(tl)))
            problems += [f"{host} {c} {v:.0f} °C" for c, v in tl if v > PROM_TEMP_MAX]

    # 6. is Prometheus still collecting?
    down_now = [m.get("job") for m, v in q("up") if v == 0]
    gaps = [(m.get("job"), v) for m, v in q(f"sum by (job) (count_over_time((up == 0)[{w}:1m]))")
            if v > 0]
    if glance is not None and (per or ports):
        hw = problems[hw_start:]
        glance.append("servers, ports: " + ("; ".join(hw) + "  <-- check" if hw else "OK"))
    if down_now:
        out.append("  data collection DOWN now: " + ", ".join(sorted(down_now)))
        problems.append("Prometheus not collecting: " + ", ".join(sorted(down_now)))
    elif gaps:
        out.append("  data collection gaps: " + ", ".join(f"{j} {v:.0f} min" for j, v in gaps))
    else:
        out.append("  data collection: all sources up")
    if os.environ.get("GRAFANA_URL"):
        out.append(f"  charts: {os.environ['GRAFANA_URL']}")
    return out


def backup_line(path: str, now_s: float, problems: list[str]) -> str:
    """One at-a-glance line about the last offsite backup run."""
    try:
        st = json.loads(Path(path).expanduser().read_text())
        age_h = (now_s - float(st["time"])) / 3600
        sizes = ", ".join(f"{k} {float(v) / 1024:.0f} KB"
                          for k, v in sorted((st.get("sizes") or {}).items()))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        problems.append("backup status unknown")
        return f"backup: status unknown ({e})  <-- check"
    if not st.get("ok"):
        problems.append(f"backup failed: {st.get('error') or '?'}")
        return f"backup: FAILED {age_h:.0f} h ago: {st.get('error') or '?'}  <-- check"
    if age_h > 26:
        problems.append(f"last backup {age_h:.0f} h ago")
        return f"backup: last OK {age_h:.0f} h ago  <-- check"
    return f"backup: OK {age_h:.0f} h ago" + (f" ({sizes})" if sizes else "")


def build_report(c: UDMClient, now_ms: int) -> tuple[str, str, int]:
    """Return (subject, body, number of problems) for the daily status email."""
    problems: list[str] = []
    out: list[str] = []
    glance: list[str] = []
    health = {h.get("subsystem"): h for h in c.get(c.legacy("stat/health"))}

    wan, www = health.get("wan", {}), health.get("www", {})
    out.append("INTERNET")
    out.append(f"  status: WAN {wan.get('status')}, www {www.get('status')}, "
               f"latency {www.get('latency', '?')} ms")
    out.append(f"  WAN IP {wan.get('wan_ip', '?')} ({wan.get('isp_name', '?')})")
    if www.get("speedtest_lastrun"):
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(www["speedtest_lastrun"]))
        out.append(f"  last speed test {when}: {www.get('xput_down', '?')} / "
                   f"{www.get('xput_up', '?')} Mbps, ping {www.get('speedtest_ping', '?')} ms")
    if wan.get("status") != "ok" or www.get("status") != "ok":
        problems.append("internet")
        glance.append("internet: DOWN  <-- check")
    else:
        glance.append(f"internet: OK, {www.get('latency', '?')} ms"
                      + (f", speed test {_num(www['xput_down']):.0f} / "
                         f"{_num(www.get('xput_up')):.0f} Mbps"
                         if _num(www.get("xput_down")) else ""))

    ignore = _csv("MONITOR_IGNORE_DEVICES")
    tmin = float(os.environ.get("MONITOR_TEMP_MIN", "5"))
    tmax = float(os.environ.get("MONITOR_TEMP_MAX", "75"))
    out.append("\nDEVICES")
    n_dev = n_up = 0
    dev_start = len(problems)
    for d in c.get(c.legacy("stat/device")):
        name = d.get("name") or d.get("model") or d.get("mac")
        ignored = (d.get("mac") or "").lower() in ignore
        n_dev += not ignored
        if d.get("state") != 1:
            if ignored:
                out.append(f"  {name}: offline (ignored)")
            else:
                out.append(f"  {name}: OFFLINE  <-- check")
                problems.append(f"{name} offline")
            continue
        n_up += not ignored
        st = d.get("system-stats") or {}
        line = (f"  {name}: online {_dur(d.get('uptime'))}, CPU {st.get('cpu', '?')}%, "
                f"RAM {st.get('mem', '?')}%, fw {d.get('version', '?')}")
        if d.get("upgradable"):
            line += " (update available)"
        out.append(line)
        for t in d.get("temperatures") or []:
            if _num(t.get("value"), None) is None:
                continue  # sensor without a reading: the minute check skips it too
            v = _num(t.get("value"))
            flag = "  <-- out of range" if not tmin <= v <= tmax else ""
            out.append(f"      {t.get('name')}: {v:.1f} °C{flag}")
            if flag:
                problems.append(f"{name} temperature {v:.0f} °C")

    glance.append(f"UniFi devices: {n_up} of {n_dev} online"
                  + ("  <-- check" if problems[dev_start:] else ""))

    vpn = health.get("vpn", {})
    if vpn.get("site_to_site_enabled") or vpn.get("remote_user_enabled"):
        out.append("\nVPN")
        if vpn.get("site_to_site_enabled"):
            out.append(f"  site-to-site: {vpn.get('site_to_site_num_active', 0)} active, "
                       f"{vpn.get('site_to_site_num_inactive', 0)} inactive")
        if vpn.get("remote_user_enabled"):
            out.append(f"  remote users connected: {vpn.get('remote_user_num_active', 0)}")

    out.append("\nCLIENTS (online now)")
    per_net: dict[str, int] = {}
    for cl in c.get(c.legacy("stat/sta")):
        net = cl.get("network") or cl.get("essid") or "?"
        per_net[net] = per_net.get(net, 0) + 1
    for net, n in sorted(per_net.items(), key=lambda x: -x[1]):
        out.append(f"  {net}: {n}")
    since_s = now_ms / 1000 - 86400
    new = [u for u in c.get(c.legacy("stat/alluser")) if (u.get("first_seen") or 0) >= since_s]
    glance.append(f"clients online: {sum(per_net.values())}"
                  + (f", {len(new)} new" if new else ""))
    if new:
        out.append("  new in the last 24 h:")
        out += [f"    {u.get('name') or u.get('hostname') or '?'} {u.get('mac')} "
                f"{u.get('oui') or ''}" for u in new]

    since = now_ms - 86400 * 1000
    counts: dict[str, int] = {}
    notable: list[tuple[int, str]] = []
    admin_ips = _csv("MONITOR_ADMIN_IPS")
    known_logins = 0
    for page in range(30):
        resp = c.post(c.v2("system-log/all"), {"pageNumber": page, "pageSize": 100},
                      unwrap=False, mutating=False)
        batch = resp.get("data", []) if isinstance(resp, dict) else []
        for e in batch:
            if e.get("timestamp", 0) < since:
                continue
            key = e.get("key") or "?"
            counts[key] = counts.get(key, 0) + 1
            ts = e["timestamp"]
            when = time.strftime("%m-%d %H:%M", time.localtime(ts / 1000))
            if key.startswith("THREAT_") or "HONEYPOT" in key:
                notable.append((ts, f"  {when} IPS {e.get('severity')}: "
                                    f"{_param(e, 'SRC_IP')} -> {_param(e, 'DST_IP')}"))
            elif key == "ADMIN_ACCESS":
                ip = str(_param(e, "IP") or "")
                if (_param(e, "ADMIN") == os.environ.get("UNIFI_USERNAME")
                        and ip.lower() in _self_ips(c.host)):
                    continue  # the monitor's own logins
                if admin_ips and ip.lower() in admin_ips:
                    known_logins += 1
                    continue
                mark = "  <-- unexpected IP" if admin_ips else ""
                notable.append((ts, f"  {when} admin login {_param(e, 'ADMIN')} from {ip}{mark}"))
                if mark:
                    problems.append(f"admin login from {ip}")
        if not batch or batch[-1].get("timestamp", 0) < since \
                or page + 1 >= resp.get("total_page_count", 0):
            break
    out.append("\nLAST 24 HOURS")
    if notable:
        out += [line for _, line in sorted(notable)]
    blocked = sum(v for k, v in counts.items() if k.startswith("TRAFFIC_BLOCKED"))
    threats = sum(v for k, v in counts.items() if k.startswith("THREAT_"))
    if known_logins:
        out.append(f"  admin logins from known IPs: {known_logins}")
    out.append(f"  events: {sum(counts.values())}, IPS threats blocked: {threats}, "
               f"firewall blocks logged: {blocked}")
    odd = sum(1 for p_ in problems if p_.startswith("admin login from"))
    glance.append(f"security: {threats} IPS block(s), {blocked} firewall block(s)"
                  + (f", {odd} unexpected admin login(s)  <-- check" if odd else ""))

    if os.environ.get("PIHOLE_FTL_DB"):
        out.append("\nPI-HOLE (last 24 h)")
        try:
            out += pihole_section(c, now_ms / 1000, problems, glance)
        except (OSError, sqlite3.Error) as e:
            out.append(f"  unavailable: {e}")
            problems.append("Pi-hole statistics unavailable")

    if os.environ.get("PROMETHEUS_URL"):
        out.append("\nTRAFFIC, WI-FI, PORTS, SERVERS (Prometheus, last 24 h)")
        base = os.environ["PROMETHEUS_URL"]
        try:
            out += prometheus_section(lambda qq: prom_query(base, qq), www, problems, glance)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            out.append(f"  unavailable: {e}")
            problems.append("Prometheus statistics unavailable")

    if os.environ.get("BACKUP_STATUS_FILE"):
        glance.append(backup_line(os.environ["BACKUP_STATUS_FILE"], now_ms / 1000, problems))

    day = time.strftime("%Y-%m-%d", time.localtime(now_ms / 1000))
    seen: dict[str, int] = {}
    for p_ in problems:
        seen[p_] = seen.get(p_, 0) + 1
    problems = [p_ + (f" ({n}x)" if n > 1 else "") for p_, n in seen.items()]
    out[:0] = ["AT A GLANCE"] + [f"  {g}" for g in glance] + [""]
    head = ("Problems: " + "; ".join(problems)) if problems else "Everything OK."
    subject = f"UniFi daily report {day}: " + (f"{len(problems)} problem(s)" if problems else "OK")
    return subject, head + "\n\n" + "\n".join(out), len(problems)


# ── HTML version of the report ──────────────────────────────────────────────

_RED, _GREEN, _GREY = "#c62828", "#2e7d32", "#6e7781"
_URL = re.compile(r"(https?://[^\s<]+)")


def _cell(text: str) -> str:
    return _URL.sub(r'<a href="\1" style="color:#0969da">\1</a>', html.escape(text))


def _flagged(text: str) -> tuple[str, str]:
    """Split 'text  <-- note' into (text, note)."""
    body, _, note = text.partition("<--")
    return body.rstrip(), note.strip()


def report_html(subject: str, body: str) -> str:
    """Render the plain-text report (see build_report) as a self-contained HTML email."""
    head, _, rest = body.partition("\n\n")
    blocks = [b.split("\n") for b in rest.split("\n\n") if b.strip()]
    td = "padding:6px 10px;border-bottom:1px solid #eaeef2;vertical-align:top"
    h: list[str] = [
        '<div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;'
        'max-width:760px;margin:0 auto;color:#1f2328;font-size:14px;line-height:1.4">',
        f'<h1 style="font-size:20px;margin:16px 0 12px">{html.escape(subject)}</h1>']
    if head.startswith("Problems:"):
        items = "".join(f"<li>{html.escape(x.strip())}</li>"
                        for x in head[len("Problems:"):].split(";") if x.strip())
        h.append(f'<div style="background:#ffebe9;border-left:5px solid {_RED};padding:10px 14px;'
                 f'margin-bottom:16px"><b style="color:{_RED}">Needs attention</b>'
                 f'<ul style="margin:6px 0 0;padding-left:20px">{items}</ul></div>')
    else:
        h.append(f'<div style="background:#dafbe1;border-left:5px solid {_GREEN};padding:10px 14px;'
                 f'margin-bottom:16px"><b style="color:{_GREEN}">&#10004; {html.escape(head)}</b></div>')

    for lines in blocks:
        title, rows = lines[0].strip(), lines[1:]
        if title == "AT A GLANCE":  # tiles, two per row
            tiles = []
            for r in rows:
                text, note = _flagged(r.strip())
                label, _, value = text.partition(": ")
                bad = bool(note)
                tiles.append(
                    f'<td width="50%" style="padding:4px"><div style="border:1px solid '
                    f'{_RED if bad else "#d0d7de"};background:{"#fff5f5" if bad else "#f6f8fa"};'
                    f'border-radius:6px;padding:8px 10px"><div style="font-size:11px;color:{_GREY};'
                    f'text-transform:uppercase;letter-spacing:.04em">{html.escape(label)}</div>'
                    f'<div style="font-size:15px;font-weight:600;color:{_RED if bad else "#1f2328"}">'
                    f'{html.escape(value)}</div></td>')
            h.append('<table width="100%" cellspacing="0" cellpadding="0" style="margin-bottom:18px">')
            for i in range(0, len(tiles), 2):
                h.append("<tr>" + "".join(tiles[i:i + 2]) + ("<td></td>" if i + 1 == len(tiles) else "")
                         + "</tr>")
            h.append("</table>")
            continue
        h.append(f'<h2 style="font-size:13px;text-transform:uppercase;letter-spacing:.05em;'
                 f'color:{_GREY};margin:20px 0 6px;border-bottom:2px solid #d0d7de;'
                 f'padding-bottom:4px">{html.escape(title)}</h2>')
        h.append('<table width="100%" cellspacing="0" cellpadding="0" style="border-collapse:collapse">')
        for r in rows:
            indent = len(r) - len(r.lstrip())
            text, note = _flagged(r.strip())
            style = f"color:{_RED};font-weight:600" if note else ""
            badge = (f' <span style="background:{_RED};color:#fff;border-radius:3px;'
                     f'padding:1px 6px;font-size:11px">{html.escape(note)}</span>') if note else ""
            if indent <= 2 and text.endswith(":"):  # sub-heading of a list
                h.append(f'<tr><td colspan="2" style="{td};font-weight:600;padding-top:10px">'
                         f'{html.escape(text[:-1])}</td></tr>')
            elif indent > 2:  # list item: "left  right" or "key: value"
                parts = re.split(r"\s{2,}", text, maxsplit=1)
                if len(parts) == 1:
                    parts = text.split(": ", 1) if ": " in text else [text, ""]
                h.append(f'<tr><td colspan="2" style="{td};padding-left:24px">'
                         f'<table width="100%" cellspacing="0" cellpadding="0"><tr>'
                         f'<td style="{style}">{_cell(parts[0])}</td>'
                         f'<td style="text-align:right;white-space:nowrap;padding-left:12px;'
                         f'{style}">{_cell(parts[1])}{badge}</td></tr></table></td></tr>')
            elif ": " in text:
                k, v = text.split(": ", 1)
                h.append(f'<tr><td style="{td};width:34%;color:{_GREY};{style}">{_cell(k)}</td>'
                         f'<td style="{td};{style}">{_cell(v)}{badge}</td></tr>')
            else:
                h.append(f'<tr><td colspan="2" style="{td};{style}">{_cell(text)}{badge}</td></tr>')
        h.append("</table>")
    h.append(f'<p style="color:{_GREY};font-size:12px;margin-top:24px">Generated by monitor.py '
             f'(read-only).</p></div>')
    return "\n".join(h)


# ── delivery ────────────────────────────────────────────────────────────────

def send(alerts: list[tuple[str, str, str]], dry_run: bool, push: bool = True,
         email: bool = True, subject: str | None = None, html_body: str | None = None) -> None:
    if not alerts:
        return
    if dry_run:
        for p, t, b in alerts:
            print(f"[{p}] {t}" + (f" — {b}" if b else ""))
        return
    ntfy = os.environ.get("NTFY_URL") if push else None
    smtp = os.environ.get("SMTP_HOST") if email else None
    sendmail = os.environ.get("SENDMAIL_CMD") if email else None
    if not (ntfy or smtp or sendmail) and push and email:
        raise ConfigError("Set NTFY_URL and/or SENDMAIL_CMD / SMTP_HOST + MAIL_TO")
    if (smtp or sendmail) and not os.environ.get("MAIL_TO"):
        raise ConfigError("Email delivery is configured but MAIL_TO is missing")
    push_errors: list[str] = []
    if ntfy:
        server, _, topic = ntfy.rstrip("/").rpartition("/")
        pushes = alerts
        if len(alerts) > NTFY_MAX_PUSHES:  # one summary instead of a burst (ntfy rate limit)
            top = max(alerts, key=lambda a: int(PRIORITY.get(a[0], "3")))[0]
            pushes = [(top, f"UniFi: {len(alerts)} alerts",
                       "\n".join(t for _, t, _ in alerts[:15])
                       + ("\n…" if len(alerts) > 15 else ""))]
        for p, t, b in pushes:
            # JSON publishing keeps non-ASCII titles intact (HTTP headers would not)
            payload = {"topic": topic, "title": t, "message": b or t,
                       "priority": int(PRIORITY.get(p, "3")),
                       "tags": ["warning"] if p in ("high", "urgent") else ["information_source"]}
            req = urllib.request.Request(server, data=json.dumps(payload).encode(),
                                         method="POST",
                                         headers={"Content-Type": "application/json"})
            if os.environ.get("NTFY_TOKEN"):
                req.add_header("Authorization", f"Bearer {os.environ['NTFY_TOKEN']}")
            try:
                urllib.request.urlopen(req, timeout=15).read()
            except (OSError, http.client.HTTPException) as e:
                # keep going: email still goes out and the run's state is still saved,
                # otherwise the same alerts would be re-sent every minute
                push_errors.append(f"{e.__class__.__name__}: {e}")
        if push_errors:
            print(f"ntfy delivery failed ({len(push_errors)}x): {push_errors[0]}",
                  file=sys.stderr)
    if smtp or sendmail:
        msg = EmailMessage()
        msg["Subject"] = _header(subject or (alerts[0][1] if len(alerts) == 1
                                             else f"UniFi: {len(alerts)} alerts"))
        msg["From"] = os.environ.get("MAIL_FROM") or os.environ.get("SMTP_USER", "")
        msg["To"] = os.environ["MAIL_TO"]
        msg.set_content("\n\n".join(f"[{p}] {t}\n{b}".rstrip() for p, t, b in alerts))
        if html_body:
            msg.add_alternative(html_body, subtype="html")
    if sendmail:  # local MTA (e.g. "msmtp -t"): credentials stay in its own config
        subprocess.run(shlex.split(sendmail), input=msg.as_bytes(), check=True, timeout=60)
    elif smtp:
        with smtplib.SMTP(smtp, int(os.environ.get("SMTP_PORT", "587")), timeout=30) as s:
            s.starttls()
            if os.environ.get("SMTP_USER"):
                s.login(os.environ["SMTP_USER"], os.environ.get("SMTP_PASSWORD", ""))
            s.send_message(msg)



CONTROLLER_DOWN_AFTER = 5  # consecutive failed runs (minutes) before alerting


def controller_down(state: dict, error: str) -> list[tuple[str, str, str]]:
    """Count failed runs; alert once when the controller has been unreachable a while."""
    n = state.get("controller_fail", 0) + 1
    state["controller_fail"] = n
    if n == CONTROLLER_DOWN_AFTER:
        return [("urgent", "UniFi controller unreachable",
                 f"the monitor could not reach it for {n} minutes: {error[:300]}")]
    return []


def controller_up(state: dict) -> list[tuple[str, str, str]]:
    n = state.pop("controller_fail", 0)
    if n >= CONTROLLER_DOWN_AFTER:
        return [("default", "UniFi controller reachable again", f"after about {n} minutes")]
    return []


def load_state(path: Path) -> dict:
    if not path.is_file():
        return {}
    try:
        state = json.loads(path.read_text())
        if isinstance(state, dict):
            return state
    except (OSError, ValueError):
        pass
    # keep the broken file for inspection and start over instead of crashing every minute
    path.replace(path.with_suffix(f".corrupt-{int(time.time())}"))
    print(f"state file {path} was unreadable; starting with a fresh baseline", file=sys.stderr)
    return {}


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f".tmp{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # holds the session cookie
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(state))
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(path)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--test", action="store_true", help="send a test notification")
    ap.add_argument("--report", action="store_true", help="email the daily status report")
    ap.add_argument("--dry-run", action="store_true", help="print alerts, do not send")
    args = ap.parse_args(argv)
    load_dotenv()
    try:
        if args.test:
            send([("default", "UniFi monitor: test", "Notifications work.")], args.dry_run)
            return 0
        settings = Settings.from_env()
        state_path = Path(os.environ.get(
            "MONITOR_STATE", Path.home() / ".local/state/udm-monitor.json")).expanduser()
        state = load_state(state_path)
        first_run = "known_clients" not in state
        try:
            client = make_client(settings, state)
            if args.report:
                subj, body, n = build_report(client, int(time.time() * 1000))
        except APIError as e:
            print(f"controller error: {e}", file=sys.stderr)
            if args.report:  # say that the report is missing instead of staying silent
                send([("high", "UniFi daily report unavailable",
                       f"The controller did not answer: {str(e)[:300]}")], args.dry_run)
                return 1
            alerts = controller_down(state, str(e))
            send(alerts, args.dry_run)
            if not args.dry_run:
                save_state(state_path, state)
            return 1
        if args.report:
            if args.dry_run:
                print(subj + "\n\n" + body)
            else:
                # full report by email, one-line summary as push
                send([("default", subj, body)], False, push=False, subject=subj,
                     html_body=report_html(subj, body))
                send([("high" if n else "low", subj, body.split("\n\n", 1)[0])], False,
                     email=False)
        else:
            mon = Monitor(client, state, int(time.time() * 1000))
            mon.alerts += controller_up(state)
            mon.run()
            if first_run:  # baseline only: do not report everything that already exists
                mon.alerts = [("low", "UniFi monitor started",
                               "Baseline saved; you will be notified about changes.")]
            send(mon.alerts, args.dry_run)
        if not args.dry_run:  # a dry run must not consume events or change flags
            save_state(state_path, state)
        return 0
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2
    except (OSError, subprocess.SubprocessError) as e:
        print(f"delivery error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
