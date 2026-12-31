#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
Athena SOC - GitHub Report
--------------------------------------
Same design as reports_identity.py, reports_office365.py and reports_gworkspace.py: key metrics with a period comparison,
an executive summary, a trend chart, exception-focused sections, a collection-health card and prioritized recommendations.

It covers the two GitHub feeds the GitHub dashboard (port 8089) shows:
  - audit log      all GitHub activity (who did what, where), with security-relevant changes called out (branch-protection bypass, deletions, access and credential changes)
  - Dependabot     new, fixed and still-open vulnerability alerts, by severity and repository
It reads the events that already exist in the indexer (wazuh-alerts-*). It adds no rule and changes no alert or report.
Severity of an audit action is decided here with the same rules as the dashboard, so the two always agree.

Source states, decided on every run from the indexer (nothing is configured per client):
  not in use  no records from the feed in the look-back period     -> left out, never mentioned
  active      records arriving within the freshness limit          -> section (or "no changes")
  stale       data exists but the newest record is past the limit  -> section with a collection-problem note
  no feed active or stale                                          -> no report is generated or sent

Usage:
  python3 reports_github.py daily
  python3 reports_github.py weekly
  python3 reports_github.py monthly
  python3 reports_github.py custom 2026-11-01T00:00:00Z 2026-11-17T23:59:59Z

Test without email:
  REPORT_GITHUB_SEND_EMAIL=false REPORT_GITHUB_SAVE_OUTPUT=true python3 reports_github.py daily
"""
import base64
import html
import json
import os
import re
import smtplib
import ssl
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formataddr

try:
    from dotenv import load_dotenv
except ImportError:  # python-dotenv is optional; plain environment variables still work
    def load_dotenv(*_args, **_kwargs):
        return False

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
load_dotenv(os.path.join(SCRIPT_DIR, ".env"))
load_dotenv()

# -----------------------------------------------------------------------------
# Configuration (no default credentials)
# -----------------------------------------------------------------------------
def _bool(name, default):
    return os.getenv(name, default).strip().lower() == "true"

ATHENA_NAME = os.getenv("ATHENA_NAME", "Athena SOC")
TENANT_NAME = os.getenv("TENANT_NAME", "Client")

REPORT_GITHUB_ENABLED = _bool("REPORT_GITHUB_ENABLED", "true")
REPORT_GITHUB_SEND_EMAIL = _bool("REPORT_GITHUB_SEND_EMAIL", "true")
REPORT_GITHUB_SAVE_OUTPUT = _bool("REPORT_GITHUB_SAVE_OUTPUT", "false")
REPORT_OUTPUT_DIR = os.getenv("REPORT_OUTPUT_DIR", os.path.join(SCRIPT_DIR, "generated_reports"))
REPORT_VERSION = "GITHUB-2026.12.10-v1"

ES_HOST = os.getenv("ES_HOST", "https://localhost:9200").rstrip("/")
ES_USERNAME = os.getenv("ES_USERNAME", "admin")
ES_PASSWORD = os.getenv("ES_PASSWORD", "")
ES_VERIFY_TLS = _bool("ES_VERIFY_TLS", "false")
ES_INDEX = os.getenv("ES_INDEX", "wazuh-alerts-*")

SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USE_TLS = _bool("SMTP_USE_TLS", "true")
SMTP_USE_SSL = _bool("SMTP_USE_SSL", "false")
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM = os.getenv("SMTP_FROM", SMTP_USERNAME)
SMTP_RECIPIENT = [v.strip() for v in os.getenv("SMTP_RECIPIENT", "").split(",") if v.strip()]

GITHUB_LOOKBACK_DAYS = max(1, int(os.getenv("GITHUB_LOOKBACK_DAYS", "30")))
GITHUB_STALE_HOURS = max(1, int(os.getenv("GITHUB_STALE_HOURS", "24")))
GITHUB_MAX_ROWS = max(10, int(os.getenv("GITHUB_MAX_ROWS", "5000")))
OLD_CRITICAL_DAYS = max(1, int(os.getenv("GITHUB_OLD_CRITICAL_DAYS", "14")))   # an open critical alert older than this is called out
TRIAGE_ROWS = 10                                                               # rows in the "top issues to triage" table
MAX_DETAIL_ROWS = max(1, int(os.getenv("GITHUB_MAX_DETAIL_ROWS", "10")))
TREND_DAYS = {"daily": 7, "weekly": 7, "monthly": 30}

LOG_FILE = os.path.join(SCRIPT_DIR, "logs", "github_reporting.log")


def log(message):
    now = time.strftime("%a %b %d %H:%M:%S %Z %Y")
    line = f"{now}: {message}\n"
    print(line, end="")
    try:
        os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
        with open(LOG_FILE, "a", encoding="utf-8") as handle:
            handle.write(line)
    except Exception:
        pass


class ReportConfigurationError(RuntimeError):
    pass


class ReportDataError(RuntimeError):
    pass


METRICS = [
    ("events", "Audit Events", "#0d47a1", "GitHub audit-log events recorded in the period"),
    ("opened", "New Vulnerability Alerts", "#d97706", "Dependabot alerts opened in the period"),
    ("fixed", "Alerts Fixed", "#059669", "Dependabot alerts fixed in the period"),
]

# -----------------------------------------------------------------------------
# Helpers copied from the other Athena reports so the layout is identical
# -----------------------------------------------------------------------------
_ISO = re.compile(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$")


def parse_datetime(value):
    """ISO-8601 as written by Wazuh ('2026-11-17T11:15:20.799+0000') and by Microsoft ('2026-11-17T11:08:54', UTC, no zone).
    Python 3.10's fromisoformat reads neither the '+0000' offset nor odd fraction lengths, so the text is normalised first."""
    if not value:
        return None
    match = _ISO.match(str(value).strip())
    if not match:
        return None
    day, clock, fraction, zone = match.groups()
    zone = "+00:00" if zone in (None, "", "Z") else (zone if ":" in zone else zone[:3] + ":" + zone[3:])
    try:
        return datetime.fromisoformat(f"{day}T{clock}.{((fraction or '0') + '000000')[:6]}{zone}")
    except ValueError:
        return None


def format_timestamp(value):
    parsed = parse_datetime(value)
    if not parsed:
        return "N/A"
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def fmt_num(value):
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return str(value)


def esc(value):
    return html.escape(str(value if value is not None else ""))


def metric_tile(label, value, colour, sub_html, href=""):
    inner = f"""
      <table width="100%" cellpadding="0" cellspacing="0" style="background:#fff;border:1px solid #e2e8f0;border-top:4px solid {colour};border-radius:8px;">
        <tr><td style="padding:12px 10px;text-align:center;">
          <div style="font-size:26px;font-weight:700;color:#0f172a;">{esc(value)}</div>
          <div style="font-size:11px;text-transform:uppercase;color:#64748b;letter-spacing:.4px;margin-top:3px;">{esc(label)}</div>
          <div style="font-size:11px;margin-top:6px;">{sub_html}</div>
        </td></tr>
      </table>"""
    if href:
        inner = f'<a href="{html.escape(href, quote=True)}" style="text-decoration:none;color:inherit;display:block;">{inner}</a>'
    return f'<td style="padding:5px;vertical-align:top;">{inner}</td>'


def section(title, body, accent="#0d47a1"):
    return f"""
    <table width="100%" cellpadding="0" cellspacing="0" style="background:#fff;border:1px solid #e2e8f0;border-radius:8px;margin:14px 0;">
      <tr><td style="padding:14px 18px;border-left:4px solid {accent};">
        <h3 style="margin:0 0 12px 0;color:#0f172a;font-size:16px;">{esc(title)}</h3>
        {body}
      </td></tr>
    </table>"""


def table(headers, rows):
    head = "".join(
        f"<th style='text-align:left;padding:8px;background:#f1f5f9;border-bottom:1px solid #cbd5e1;font-size:12px;'>{esc(h)}</th>"
        for h in headers
    )
    body = "".join(
        "<tr>" + "".join(
            f"<td style='padding:8px;border-bottom:1px solid #e2e8f0;font-size:12px;vertical-align:top;'>{cell}</td>"
            for cell in row
        ) + "</tr>"
        for row in rows
    )
    return f"<table width='100%' cellpadding='0' cellspacing='0' style='border-collapse:collapse;'><tr>{head}</tr>{body}</table>"


def note(text):
    return f"<p style='margin:8px 0 0 0;color:#64748b;font-size:12px;'>{esc(text)}</p>"

_FONT = {
    "0": "01110 10001 10011 10101 11001 10001 01110", "1": "00100 01100 00100 00100 00100 00100 01110",
    "2": "01110 10001 00001 00010 00100 01000 11111", "3": "11110 00001 00001 01110 00001 00001 11110",
    "4": "00010 00110 01010 10010 11111 00010 00010", "5": "11111 10000 11110 00001 00001 10001 01110",
    "6": "00110 01000 10000 11110 10001 10001 01110", "7": "11111 00001 00010 00100 01000 01000 01000",
    "8": "01110 10001 10001 01110 10001 10001 01110", "9": "01110 10001 10001 01111 00001 00010 01100",
    "-": "00000 00000 00000 11111 00000 00000 00000",
}


def _rgb(hex_colour):
    value = hex_colour.lstrip("#")
    return tuple(int(value[i:i + 2], 16) for i in (0, 2, 4))


def _png(width, height, rgb_bytes):
    import struct
    import zlib

    def chunk(tag, data):
        body = tag + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    stride = width * 3
    raw = b"".join(b"\x00" + bytes(rgb_bytes[y * stride:(y + 1) * stride]) for y in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def render_trend_png(trend, width=960, height=300):
    """One line per key metric, one colour per metric, shared y axis, daily points."""
    ss = 2  # supersampling factor for smooth lines
    ts = 2 * ss  # canvas pixels per font pixel (2 real pixels)
    w, h = width * ss, height * ss
    canvas = bytearray(b"\xff" * (w * h * 3))

    def put(x, y, colour):
        if 0 <= x < w and 0 <= y < h:
            i = (y * w + x) * 3
            canvas[i:i + 3] = bytes(colour)

    def disc(cx, cy, radius, colour):
        r2 = radius * radius
        for yy in range(int(cy - radius), int(cy + radius) + 1):
            for xx in range(int(cx - radius), int(cx + radius) + 1):
                if (xx - cx) ** 2 + (yy - cy) ** 2 <= r2:
                    put(xx, yy, colour)

    def text(x, y, value, colour, scale):
        for ch in value:
            rows = _FONT.get(ch)
            if rows:
                for ry, row in enumerate(rows.split()):
                    for rx, bit in enumerate(row):
                        if bit == "1":
                            for dy in range(scale):
                                for dx in range(scale):
                                    put(x + rx * scale + dx, y + ry * scale + dy, colour)
            x += 6 * scale

    days, series = trend["days"], trend["series"]
    n = max(1, len(days))
    left, right, top, bottom = 44 * ss, 14 * ss, 14 * ss, 30 * ss
    plot_w, plot_h = w - left - right, h - top - bottom
    peak = max([1] + [v for values in series.values() for v in values])
    ymax = max(4, -(-peak // 4) * 4)
    grey, axis = _rgb("#cbd5e1"), _rgb("#64748b")

    for k in range(5):  # grid lines and y labels
        y = top + plot_h - int(plot_h * k / 4)
        for x in range(left, w - right):
            put(x, y, grey)
        label = str(ymax * k // 4)
        text(left - 6 * ss - len(label) * 6 * ts + ts, y - 7 * ts // 2, label, axis, ts)
    colw = plot_w / n

    def px(i):
        return left + (i + 0.5) * colw

    def py(v):
        return top + plot_h - plot_h * v / ymax

    step = max(1, int(-(-(34 * 2 * ss) // max(1.0, colw))))  # keep date labels from overlapping
    for i, day in enumerate(days):
        if i % step == 0:
            label = day[5:]
            text(int(px(i) - len(label) * 6 * ts / 2 + ts / 2), h - bottom + 9 * ss, label, axis, ts)

    for key, _label, colour, _desc in METRICS:
        rgb = _rgb(colour)
        values = series.get(key, [0] * n)
        points = [(px(i), py(v)) for i, v in enumerate(values)]
        for (x1, y1), (x2, y2) in zip(points, points[1:]):
            length = max(1, int(((x2 - x1) ** 2 + (y2 - y1) ** 2) ** 0.5))
            for s in range(length * 2 + 1):
                t = s / (length * 2)
                disc(x1 + (x2 - x1) * t, y1 + (y2 - y1) * t, 1.6 * ss, rgb)
        for x, y in points:
            disc(x, y, 3.4 * ss, rgb)
            disc(x, y, 1.5 * ss, (255, 255, 255))

    small = bytearray(width * height * 3)  # average each 2x2 block
    for y in range(height):
        r0 = canvas[(2 * y) * w * 3:(2 * y + 1) * w * 3]
        r1 = canvas[(2 * y + 1) * w * 3:(2 * y + 2) * w * 3]
        base = y * width * 3
        for x in range(width):
            a = x * 6
            for c in range(3):
                small[base + x * 3 + c] = (r0[a + c] + r0[a + 3 + c] + r1[a + c] + r1[a + 3 + c]) // 4
    return _png(width, height, small)




# -----------------------------------------------------------------------------
# Classification: the same rules as the dashboard (build/app.js), so report and dashboard agree
# -----------------------------------------------------------------------------
VULN_ACTION = re.compile(r"^(repository_vulnerability_alert|dependabot_|repository_advisory|repository_dependency_graph|repository_content_analysis|dependency_graph)")
HI = re.compile(r"policy_override|(^|\.)destroy$|disable|repo\.access|remove_member|transfer|two_factor_requirement|\.delete$")
SECRETS = re.compile(r"^(hook|integration_installation|oauth_application|personal_access_token|secret_scanning|repository_secret_scanning|deploy_key|public_key|ssh_certificate|org_credential_authorization)")
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEV_COLOUR = {"critical": "#991b1b", "high": "#dc2626", "medium": "#d97706", "low": "#475569"}


def get(obj, path):
    cur = obj
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def nul(value):
    """Collector fields are strings in the index; a JSON null arrives as the text 'null'."""
    return None if value in (None, "", "null", "None") else value


def iso_z(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def sensitive_level(action, rule_level):
    """Effective level of an audit action, or 0 when it is not a sensitive change. Alert-created events (Dependabot) are
    never audit changes: Dependabot has its own section."""
    if VULN_ACTION.match(action or ""):
        return 0
    eff = max(rule_level, 9 if HI.search(action or "") else 0)
    return eff if eff >= 9 else 0


def action_text(action):
    return str(action or "event").replace("_", " ").replace(".", " ")

# -----------------------------------------------------------------------------
# Indexer access
# -----------------------------------------------------------------------------
def es_search(body):
    req = urllib.request.Request(f"{ES_HOST}/{ES_INDEX}/_search", data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    token = base64.b64encode(f"{ES_USERNAME}:{ES_PASSWORD}".encode()).decode()
    req.add_header("Authorization", "Basic " + token)
    ctx = None
    if ES_HOST.startswith("https"):
        ctx = ssl.create_default_context()
        if not ES_VERIFY_TLS:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=60, context=ctx) as resp:
            return json.load(resp)
    except Exception as exc:
        raise ReportDataError(f"indexer query failed: {exc}")


search = es_search      # replaceable in tests

AUDIT_Q = [{"term": {"data.integration": "github"}}, {"exists": {"field": "data.github.action"}}]
DEP_Q = [{"term": {"data.integration": "dependabot"}}]
DEP_NOT_BEAT = [{"term": {"data.record": "heartbeat"}}]

FEEDS = [
    {"id": "audit", "label": "GitHub audit log", "integration": "github"},
    {"id": "dependabot", "label": "Dependabot alerts", "integration": "dependabot"},
]

# -----------------------------------------------------------------------------
# Discovery and data
# -----------------------------------------------------------------------------
def discover(end):
    """[{feed, state, newest}] for every feed: 'unused' (left out), 'active' or 'stale'."""
    out = []
    for feed in FEEDS:
        body = {"size": 1, "sort": [{"@timestamp": "desc"}], "_source": ["@timestamp"],
                "query": {"bool": {"filter": [{"term": {"data.integration": feed["integration"]}},
                          {"range": {"@timestamp": {"gte": iso_z(end - timedelta(days=GITHUB_LOOKBACK_DAYS)), "lte": iso_z(end)}}}]}}}
        hits = search(body).get("hits", {}).get("hits", [])
        newest = parse_datetime(get(hits[0], "_source.@timestamp")) if hits else None
        if newest is None:
            state = "unused"
        elif end - newest > timedelta(hours=GITHUB_STALE_HOURS):
            state = "stale"
        else:
            state = "active"
        out.append({"feed": feed, "state": state, "newest": newest})
    return out


def fetch_audit(start, end):
    """Audit events in [start, end]. An event counts at the time GitHub says it happened, like the dashboard."""
    fields = ["@timestamp", "rule.level", "data.github.@timestamp", "data.github._document_id", "data.github.action", "data.github.actor",
              "data.github.user", "data.github.actor_is_bot", "data.github.actor_location", "data.github.org", "data.github.repo",
              "data.github.repository", "data.github.actor_ip"]
    body = {"size": GITHUB_MAX_ROWS, "sort": [{"@timestamp": "desc"}], "_source": fields,
            "query": {"bool": {"filter": AUDIT_Q + [{"range": {"@timestamp": {"gte": iso_z(start - timedelta(days=1)), "lte": iso_z(end + timedelta(days=1))}}}]}}}
    res = search(body).get("hits", {}).get("hits", [])
    rows, seen = [], set()
    for hit in res:
        s = hit.get("_source", {})
        g = get(s, "data.github") or {}
        key = g.get("_document_id") or hit.get("_id")
        if key in seen:
            continue
        seen.add(key)
        try:
            ms = float(g.get("@timestamp"))
        except (TypeError, ValueError):
            ms = 0
        when = datetime.fromtimestamp(ms / 1000, timezone.utc) if ms > 1e11 else parse_datetime(s.get("@timestamp"))
        if not when or not (start <= when <= end):
            continue
        try:
            level = int(float(get(s, "rule.level") or 3))
        except (TypeError, ValueError):
            level = 3
        eff = sensitive_level(g.get("action"), level)
        loc = g.get("actor_location")
        rows.append({"time": when, "action": str(g.get("action") or ""), "actor": str(g.get("actor") or g.get("user") or "system"),
                     "repo": str(g.get("repo") or g.get("repository") or ""), "org": str(g.get("org") or ""),
                     "cc": (loc.get("country_code") if isinstance(loc, dict) else "") or "", "ip": str(nul(g.get("actor_ip")) or ""),
                     "level": eff, "sensitive": eff > 0, "vuln": bool(VULN_ACTION.match(g.get("action") or "")), "bot": str(g.get("actor_is_bot")).lower() == "true" or str(g.get("actor") or "").endswith("[bot]")})
    return rows, len(res) >= GITHUB_MAX_ROWS


def fetch_alerts():
    """One record per repository + alert number, latest state wins (a Dependabot alert is reported again on every change)."""
    fields = ["@timestamp", "data.repo", "data.number", "data.state", "data.severity", "data.cvss_score", "data.cve_id", "data.cvss_score", "data.package",
              "data.patched_version", "data.summary", "data.created_at", "data.updated_at", "data.fixed_at", "data.dismissed_at",
              "data.auto_dismissed_at", "data.html_url"]
    body = {"size": 10000, "sort": [{"@timestamp": "asc"}], "_source": fields,
            "query": {"bool": {"filter": DEP_Q, "must_not": DEP_NOT_BEAT}}}
    res = search(body).get("hits", {}).get("hits", [])
    best = {}
    for hit in res:
        s = hit.get("_source", {})
        d = get(s, "data") or {}
        if not d.get("repo") or d.get("number") in (None, ""):
            continue
        key = f"{d['repo']}#{d['number']}"
        rank = (str(d.get("updated_at") or ""), str(s.get("@timestamp") or ""))
        if key not in best or rank >= best[key][0]:
            best[key] = (rank, d)
    out = []
    for key, (_rank, d) in best.items():
        sev = str(d.get("severity") or "").lower()
        out.append({"key": key, "repo": str(d["repo"]), "number": d["number"], "sev": sev if sev in SEV_RANK else "low",
                    "state": str(d.get("state") or "").lower(), "package": str(nul(d.get("package")) or ""),
                    "cve": str(nul(d.get("cve_id")) or ""), "cvss": _num(d.get("cvss_score")), "patched": str(nul(d.get("patched_version")) or ""),
                    "summary": str(nul(d.get("summary")) or ""), "url": str(nul(d.get("html_url")) or ""),
                    "created": parse_datetime(nul(d.get("created_at"))), "fixed": parse_datetime(nul(d.get("fixed_at"))),
                    "dismissed": parse_datetime(nul(d.get("dismissed_at")) or nul(d.get("auto_dismissed_at")))})
    return out, len(res) >= 10000


def _num(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def open_at(alert, when):
    """Was the alert still open at `when`? (created before, and neither fixed nor dismissed before.)"""
    if not alert["created"] or alert["created"] > when:
        return False
    closed = [t for t in (alert["fixed"], alert["dismissed"]) if t]
    return not closed or min(closed) > when


def in_window(value, start, end):
    return bool(value) and start <= value <= end


def window_counts(audit, alerts, start, end):
    act = [r for r in audit if not r["vuln"] and start <= r["time"] <= end]
    return {"events": len(act), "actors": len({r["actor"] for r in act if not r["bot"] and r["actor"] != "system"}),
            "sensitive": sum(1 for r in audit if r["sensitive"] and start <= r["time"] <= end),
            "opened": sum(1 for a in alerts if in_window(a["created"], start, end)),
            "fixed": sum(1 for a in alerts if in_window(a["fixed"], start, end)),
            "open_hc": sum(1 for a in alerts if a["sev"] in ("critical", "high") and open_at(a, end))}


def collect_stats(time_from, time_to, report_type):
    start, end = parse_datetime(time_from), parse_datetime(time_to)
    length = end - start
    days_n = TREND_DAYS.get(report_type, min(30, max(7, length.days + 1)))
    fetch_start = min(start - length, end - timedelta(days=days_n))
    feeds = [d for d in discover(end) if d["state"] != "unused"]
    ids = {d["feed"]["id"] for d in feeds}
    audit, alerts, capped = [], [], []
    if "audit" in ids:
        audit, cap = fetch_audit(fetch_start, end)
        if cap:
            capped.append("GitHub audit log")
    if "dependabot" in ids:
        alerts, cap = fetch_alerts()
        if cap:
            capped.append("Dependabot alerts")
    cur = window_counts(audit, alerts, start, end)
    prev = window_counts(audit, alerts, start - length, start - timedelta(microseconds=1))
    days = [(end.date() - timedelta(days=days_n - 1 - i)).isoformat() for i in range(days_n)]
    series = {k: [0] * days_n for k, _l, _c, _d in METRICS}

    def bump(key, when):
        day = when.astimezone(timezone.utc).date().isoformat()
        if day in days:
            series[key][days.index(day)] += 1
    for r in audit:
        if not r["vuln"]:
            bump("events", r["time"])
    for a in alerts:
        if a["created"]:
            bump("opened", a["created"])
        if a["fixed"]:
            bump("fixed", a["fixed"])
    rows = sorted([r for r in audit if r["sensitive"] and start <= r["time"] <= end], key=lambda r: r["time"], reverse=True)
    new_alerts = sorted([a for a in alerts if in_window(a["created"], start, end)], key=lambda a: (-SEV_RANK[a["sev"]], a["created"]))
    open_now = [a for a in alerts if open_at(a, end)]
    open_crit = sorted([a for a in open_now if a["sev"] == "critical"], key=lambda a: a["created"])
    old_crit = [a for a in open_crit if end - a["created"] > timedelta(days=OLD_CRITICAL_DAYS)]
    in_period = [r for r in audit if start <= r["time"] <= end]
    sev_counts = {k: (sum(1 for a in alerts if a["sev"] == k and open_at(a, end)),
                      sum(1 for a in alerts if a["sev"] == k and open_at(a, start))) for k in ("critical", "high", "medium", "low")}
    far = datetime.max.replace(tzinfo=timezone.utc)
    triage = sorted(open_now, key=lambda a: (-SEV_RANK[a["sev"]], -a["cvss"], a["created"] or far))[:TRIAGE_ROWS]
    actors, acts, repo_act = {}, {}, set()
    for r in in_period:
        if r["vuln"]:
            continue
        actors[r["actor"]] = actors.get(r["actor"], 0) + 1
        acts[r["action"]] = acts.get(r["action"], 0) + 1
        if r["repo"]:
            repo_act.add(r["repo"])
    repos = {}
    for a in open_now:
        if a["sev"] in ("critical", "high"):
            repos[a["repo"]] = repos.get(a["repo"], 0) + 1
    if any(r["level"] >= 12 for r in rows) or any(a["sev"] == "critical" for a in new_alerts):
        risk = "Critical"
    elif rows or any(a["sev"] == "high" for a in new_alerts) or old_crit:
        risk = "High"
    elif cur["open_hc"] or any(d["state"] == "stale" for d in feeds):
        risk = "Medium"
    else:
        risk = "Low"
    newest = max([d["newest"] for d in feeds if d["newest"]], default=None)
    return {"feeds": feeds, "sev_counts": sev_counts, "triage": triage, "open_total": len(open_now), "audit_total": cur["events"], "audit_repos": len(repo_act), "top_actions": sorted(acts.items(), key=lambda kv: -kv[1]), "rows": rows, "new_alerts": new_alerts, "open_crit": open_crit,
            "old_crit": old_crit, "open_now": open_now, "metrics": cur, "previous": prev, "trend": {"days": days, "series": series},
            "actors": sorted(actors.items(), key=lambda kv: -kv[1]), "repos": sorted(repos.items(), key=lambda kv: -kv[1]),
            "risk": risk, "newest": newest, "capped": capped, "period": {"from": time_from, "to": time_to}}

# -----------------------------------------------------------------------------
# Rule-based narrative (no LLM: nothing leaves the server)
# -----------------------------------------------------------------------------
def risk_color(risk):
    return {"Critical": "#991b1b", "High": "#dc2626", "Medium": "#d97706", "Low": "#059669"}.get(risk, "#475569")


def platform_status(stats):
    feeds = stats["feeds"]
    stale = [d for d in feeds if d["state"] == "stale"]
    if not feeds or len(stale) == len(feeds):
        return "Offline", "#dc2626"
    if stale:
        return "Degraded", "#d97706"
    return "Operational", "#059669"


def health_issue_lines(stats):
    out = []
    for d in stats["feeds"]:
        if d["state"] == "stale":
            when = format_timestamp(d["newest"]) if d["newest"] else None
            out.append(f"{d['feed']['label']}: no recent records" + (f" (newest {when})." if when else ".")
                       + " Changes and alerts may be missing until collection is restored.")
    for name in stats["capped"]:
        out.append(f"{name}: the result hit the row limit, so counts may be low. Raise GITHUB_MAX_ROWS or shorten the period.")
    return out


def age_days(alert, end):
    return max(0, (end - alert["created"]).days) if alert["created"] else 0


def by_repo(alerts):
    """[(repo, [alerts oldest first])], the repository with most alerts first."""
    groups = {}
    for a in alerts:
        groups.setdefault(a["repo"], []).append(a)
    return sorted(((r, sorted(v, key=lambda a: a["created"] or datetime.max.replace(tzinfo=timezone.utc))) for r, v in groups.items()),
                  key=lambda kv: -len(kv[1]))


def pkg_list(alerts, limit=3):
    names = []
    for a in alerts:
        n = a["package"] or "a dependency"
        if n.lower() not in [x.lower() for x in names]:
            names.append(n)
    return ", ".join(names[:limit]) + (f" and {len(names) - limit} more" if len(names) > limit else "")


def plural(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"


def build_narrative(stats):
    m, end = stats["metrics"], parse_datetime(stats["period"]["to"])
    parts = []
    if any(d["feed"]["id"] == "audit" for d in stats["feeds"]):
        parts.append(f"{plural(stats['audit_total'], 'audit event')} from {m['actors']} {'person' if m['actors'] == 1 else 'people'} across {plural(stats['audit_repos'], 'repository').replace('repositorys', 'repositories')}"
                     + (f", {m['sensitive']} of them security-relevant" if m["sensitive"] else ", none security-relevant"))
    if any(d["feed"]["id"] == "dependabot" for d in stats["feeds"]):
        crit = sum(1 for a in stats["new_alerts"] if a["sev"] == "critical")
        high = sum(1 for a in stats["new_alerts"] if a["sev"] == "high")
        parts.append(f"{plural(m['opened'], 'new vulnerability alert')} ({crit} critical, {high} high) and {m['fixed']} fixed")
        parts.append(f"{plural(len(stats['open_crit']), 'critical alert')} still open"
                     + (f", {len(stats['old_crit'])} for more than {OLD_CRITICAL_DAYS} days" if stats["old_crit"] else ""))
    return "; ".join(parts).capitalize() + "." if parts else "No GitHub data was recorded in this period."


def required_action(row):
    a = row["action"]
    if "policy_override" in a:
        return "Confirm the branch-protection bypass was approved. If not, restore the rule and review the actor's pushes."
    if re.search(r"remove_member|repo\.access|add_member|update_member|team\.add_repository", a):
        return "Check the access change against its request; revert it if it was not approved."
    if re.search(r"transfer|destroy|\.delete$", a):
        return "Confirm the deletion or transfer was intended. If not, restore from backup and review the actor's activity."
    if "two_factor" in a or "disable" in a:
        return "Confirm the security setting change was approved and re-enable it if not."
    return "Check the change against its change request."


def period_label(report_type, time_from, time_to):
    """Human period for titles and subjects: a day for daily, a date range otherwise."""
    start, end = parse_datetime(time_from), parse_datetime(time_to)
    if report_type == "daily":
        return end.strftime("%b %d, %Y")
    first = start.strftime("%b %d") if start.year == end.year else start.strftime("%b %d, %Y")
    return f"{first} - {end.strftime('%b %d, %Y')}"


def where(row):
    return " / ".join(x for x in (row["repo"], row["cc"]) if x) or "N/A"


def build_key_findings(stats):
    out = []
    for r in stats["rows"][:MAX_DETAIL_ROWS]:
        out.append(f"{'Critical' if r['level'] >= 12 else 'High'}: {action_text(r['action'])} on {r['repo'] or r['org'] or 'the organization'}, "
                   f"done by {r['actor']}{' from ' + r['cc'] if r['cc'] else ''} ({format_timestamp(r['time'])})")
    if len(stats["rows"]) > MAX_DETAIL_ROWS:
        out.append(f"+ {len(stats['rows']) - MAX_DETAIL_ROWS} more security-relevant change(s), see the detail table below.")
    for repo, items in by_repo([a for a in stats["new_alerts"] if a["sev"] == "critical"])[:5]:
        out.append(f"Critical: {plural(len(items), 'new alert')} on {repo}: {pkg_list(items)}")
    return out


def build_positive_observations(stats):
    out = []
    ids = {d["feed"]["id"] for d in stats["feeds"]}
    if "audit" in ids and not stats["rows"]:
        out.append("No security-relevant GitHub changes (protection bypass, deletions, access or credential changes) in this period.")
    if "dependabot" in ids:
        if stats["metrics"]["fixed"] > stats["metrics"]["opened"]:
            out.append(f"More alerts were fixed ({stats['metrics']['fixed']}) than opened ({stats['metrics']['opened']}): the backlog is shrinking.")
        if not stats["open_crit"]:
            out.append("No critical vulnerability alert is open.")
    if stats["feeds"] and not any(d["state"] == "stale" for d in stats["feeds"]):
        out.append("Every GitHub data source is reporting current data.")
    return out


def build_recommendations(stats):
    """Specific, ordered steps: sensitive changes first, then critical alerts, then backlog and platform."""
    end, steps, cap = parse_datetime(stats["period"]["to"]), [], 3
    for r in stats["rows"][:cap]:
        steps.append(f"Review {action_text(r['action'])} on {r['repo'] or r['org'] or 'the organization'} by {r['actor']}: {required_action(r)}")
    if len(stats["rows"]) > cap:
        steps.append(f"{len(stats['rows']) - cap} more security-relevant change(s): apply the same check to each row in the detail table.")
    for repo, items in by_repo(stats["old_crit"])[:cap]:
        steps.append(f"Patch {repo}: {plural(len(items), 'critical alert')} open more than {OLD_CRITICAL_DAYS} days, oldest {age_days(items[0], end)} days "
                     f"({pkg_list(items)}).")
    fresh = [a for a in stats["new_alerts"] if a["sev"] == "critical" and a not in stats["old_crit"]]
    for repo, items in by_repo(fresh)[:cap]:
        steps.append(f"Triage the {plural(len(items), 'new critical alert')} on {repo}: upgrade {pkg_list(items)}.")
    if stats["repos"]:
        top = ", ".join(f"{r} ({n})" for r, n in stats["repos"][:3])
        steps.append(f"Start the backlog with the repositories carrying most open critical and high alerts: {top}.")
    if any("policy_override" in r["action"] for r in stats["rows"]):
        steps.append("Branch protection was bypassed: remove bypass permissions from everyone who does not need them and require approvals for admins.")
    steps += [f"Restore collection for {d['feed']['label']}: no recent records are arriving, so this report may be incomplete."
              for d in stats["feeds"] if d["state"] == "stale"]
    return steps

# -----------------------------------------------------------------------------
# HTML (same layout and colours as the other Athena reports)
# -----------------------------------------------------------------------------
def delta_html(current, previous, good_down=True):
    change = current - previous
    if change == 0:
        return "<span style='color:#64748b;'>&#9644; no change</span>"
    bad = change > 0 if good_down else change < 0
    colour = "#475569" if good_down is None else "#dc2626" if bad else "#059669"
    return f"<span style='color:{colour};'>{'&#9650;' if change > 0 else '&#9660;'} {abs(change):,}</span>"


def build_key_metrics_html(stats):
    m, p = stats["metrics"], stats["previous"]
    vs = " <span style='color:#94a3b8;'>vs previous period</span>"
    tiles = [metric_tile(label, fmt_num(m[key]), colour, delta_html(m[key], p[key], None if key == "events" else key != "fixed") + vs)
             for key, label, colour, _d in METRICS]
    tiles.insert(1, metric_tile("Active People", fmt_num(m["actors"]), "#475569", delta_html(m["actors"], p["actors"], None) + vs))
    tiles.append(metric_tile("Open Critical / High", fmt_num(m["open_hc"]), "#0d47a1", delta_html(m["open_hc"], p["open_hc"]) + vs))
    status, status_colour = platform_status(stats)
    last = format_timestamp(stats["newest"]) if stats["newest"] else "no records"
    tiles.append(metric_tile("Platform Status", status, status_colour, f"<span style='color:#64748b;'>newest record {esc(last)}</span>"))
    width = 100 // len(tiles)
    cells = "".join(t.replace("<td style=", f'<td width="{width}%" style=', 1) for t in tiles)
    return f'<table width="100%" cellpadding="0" cellspacing="0"><tr>{cells}</tr></table>'


def build_exec_summary_html(stats):
    risk = stats["risk"]
    status, status_colour = platform_status(stats)
    findings, positives, recs = build_key_findings(stats), build_positive_observations(stats), build_recommendations(stats)

    def bullets(items, ordered=False):
        tag = "ol" if ordered else "ul"
        return f"<{tag} style='margin:0;padding-left:20px;'>" + "".join(f"<li style='margin:5px 0;'>{esc(i)}</li>" for i in items) + f"</{tag}>"

    def box(title, body, bg, edge, head):
        return (f"<div style='background:{bg};border-left:4px solid {edge};padding:11px 13px;border-radius:6px;margin-top:12px;'>"
                f"<div style='font-weight:700;color:{head};margin-bottom:5px;'>{esc(title)}</div>{body}</div>")

    findings_html = ("<div style='margin-top:12px;font-weight:700;'>Key Findings</div>" + bullets(findings)) if findings else ""
    scope = "".join(
        f"<span style='display:inline-block;background:{'#fef2f2' if d['state'] == 'stale' else '#ecfdf5'};color:{'#991b1b' if d['state'] == 'stale' else '#065f46'};"
        f"border:1px solid {'#fecaca' if d['state'] == 'stale' else '#a7f3d0'};padding:3px 9px;border-radius:12px;font-size:12px;font-weight:600;margin:2px 6px 2px 0;'>"
        f"{esc(d['feed']['label'])} &middot; {'collection problem' if d['state'] == 'stale' else 'active'}</span>" for d in stats["feeds"])
    return f"""
    <table width="100%" cellpadding="0" cellspacing="0" style="background:#fff;border:1px solid #cbd5e1;border-radius:8px;margin:12px 0;">
      <tr><td style="padding:15px 18px;color:#1e293b;font-size:14px;line-height:1.5;border-left:4px solid {risk_color(risk)};">
        <div style="font-weight:700;font-size:16px;margin-bottom:9px;">Executive Summary &mdash; GitHub Changes and Vulnerabilities</div>
        <div style="margin-bottom:10px;">
          <span style="display:inline-block;background:{risk_color(risk)};color:#fff;padding:5px 10px;border-radius:14px;font-size:12px;font-weight:700;margin-right:6px;">
            Overall Risk: {esc(risk)}</span>
          <span style="display:inline-block;background:{status_colour};color:#fff;padding:5px 10px;border-radius:14px;font-size:12px;font-weight:700;">
            Platform: {esc(status)}</span>
        </div>
        <div style="margin-bottom:8px;"><b>Data sources:</b> {scope}</div>
        <div>{esc(build_narrative(stats))}</div>
        {findings_html}
        {box('Positive Observations', bullets(positives) if positives else 'No positive observation is available for this period.', '#ecfdf5', '#059669', '#065f46')}
        {box('Recommendations', bullets(recs, True) if recs else 'No action is required for this period.', '#fff7ed', '#d97706', '#92400e')}
      </td></tr>
    </table>"""


def build_trend_html(stats, chart_src):
    days = stats["trend"]["days"]
    legend = "".join(
        f"<span style='display:inline-block;margin:2px 14px 2px 0;font-size:12px;color:#334155;'>"
        f"<span style='display:inline-block;width:12px;height:12px;background:{colour};border-radius:2px;vertical-align:-2px;margin-right:5px;'></span>{esc(label)}</span>"
        for _key, label, colour, _desc in METRICS)
    body = (f"<div style='margin-bottom:8px;'>{legend}</div>"
            f"<img src=\"{chart_src}\" width=\"960\" alt=\"Daily trend of GitHub changes and alerts\" style=\"width:100%;max-width:960px;height:auto;border:0;display:block;\">"
            f"<p style='margin:8px 0 0 0;color:#64748b;font-size:12px;'>Daily values, {esc(days[0][5:])} to {esc(days[-1][5:])} (UTC), by the time each change or alert was recorded.</p>")
    return section("Trend of Key Metrics", body, "#0d47a1")


def sev_pill(sev):
    return (f"<span style='display:inline-block;background:{SEV_COLOUR[sev]};color:#fff;padding:2px 8px;border-radius:10px;font-size:11px;font-weight:700;'>"
            f"{esc(sev.title())}</span>")


def build_change_table(rows):
    out = [[esc(format_timestamp(r["time"])), f"<b>{esc(action_text(r['action']))}</b>", esc(where(r)),
            esc(r["actor"]) + (f"<div style='color:#64748b;'>{esc(r['ip'])}</div>" if r["ip"] else ""), esc(required_action(r))]
           for r in rows[:MAX_DETAIL_ROWS]]
    more = len(rows) - MAX_DETAIL_ROWS
    return table(["Time", "Change", "Repository / Country", "Done By", "Required Action"], out) + (note(f"+ {more} more change(s) not shown.") if more > 0 else "")


def build_severity_row_html(stats):
    """Open Dependabot alerts at the end of the period by severity, with the change since the start of it."""
    if not any(d["feed"]["id"] == "dependabot" for d in stats["feeds"]):
        return ""
    vs = " <span style='color:#94a3b8;'>vs start of period</span>"
    tiles = [metric_tile(f"Open {k.title()}", fmt_num(now), SEV_COLOUR[k], delta_html(now, before) + vs)
             for k, (now, before) in stats["sev_counts"].items()]
    width = 100 // len(tiles)
    cells = "".join(t.replace("<td style=", f'<td width="{width}%" style=', 1) for t in tiles)
    return f'<table width="100%" cellpadding="0" cellspacing="0" style="margin-top:6px;"><tr>{cells}</tr></table>'


def build_triage_table(stats, end):
    """The ten open issues to triage first: severity, then CVSS score, then age. Each row links to the alert on GitHub."""
    new_keys = {a["key"] for a in stats["new_alerts"]}
    out = []
    for i, a in enumerate(stats["triage"], 1):
        link = (f"<a href=\"{html.escape(a['url'], quote=True)}\" style='color:#0d47a1;font-weight:700;'>#{esc(a['number'])}</a>"
                if a["url"].startswith("https://") else f"#{esc(a['number'])}")
        score = f"<div style='color:#64748b;'>CVSS {a['cvss']:.1f}</div>" if a["cvss"] else ""
        out.append([str(i), sev_pill(a["sev"]) + ("<div style='color:#d97706;font-weight:700;font-size:11px;'>NEW</div>" if a["key"] in new_keys else ""),
                    esc(a["repo"].split("/")[-1]) + f"<div style='color:#64748b;'>{esc(a['repo'].split('/')[0])}</div>",
                    esc(a["package"] or "N/A") + (f"<div style='color:#64748b;'>{esc(a['cve'])}</div>" if a["cve"] else "") + score,
                    esc(a["patched"] or "no fix yet"), esc(f"{age_days(a, end)} d"), link])
    shown = len(stats["triage"])
    more = stats["open_total"] - shown
    return (table(["#", "Severity", "Repository", "Package", "Fixed In", "Age", "Alert"], out)
            + note(f"Top {shown} of {fmt_num(stats['open_total'])} open alerts, ordered by severity, then CVSS score, then age. "
                   "The alert number opens the alert on GitHub." + (f" {fmt_num(more)} more are open." if more > 0 else "")))


def build_collection_html(stats):
    issues = "".join(f"<li style='margin:4px 0;'>{esc(i)}</li>" for i in health_issue_lines(stats))
    return section("Log Collection Needs Attention", f"<ul style='margin:0;padding-left:20px;'>{issues}</ul>", "#dc2626")


def build_glance_html(stats):
    m, rows = stats["metrics"], []
    for d in stats["feeds"]:
        last = format_timestamp(d["newest"]) if d["newest"] else "no records"
        state = "Collection problem" if d["state"] == "stale" else "Active"
        if d["feed"]["id"] == "audit":
            detail = f"{stats['audit_total']} event(s), {m['actors']} people, {stats['audit_repos']} repositories, {m['sensitive']} security-relevant"
            if stats["actors"]:
                detail += "; most active: " + ", ".join(f"{a} ({n})" for a, n in stats["actors"][:3])
            if stats["top_actions"]:
                detail += "; most common: " + ", ".join(f"{action_text(a)} ({n})" for a, n in stats["top_actions"][:3])
        else:
            detail = f"{m['opened']} opened, {m['fixed']} fixed, {len(stats['open_now'])} open now"
            if stats["repos"]:
                detail += "; most critical/high open: " + ", ".join(f"{r.split('/')[-1]} ({n})" for r, n in stats["repos"][:3])
        rows.append((d["feed"]["label"], f"{state}; {detail}; newest record {last}"))
    cells = "".join(f"<tr><td style='padding:6px 8px;color:#64748b;font-size:12px;width:150px;vertical-align:top;'>{esc(k)}</td>"
                    f"<td style='padding:6px 8px;font-size:13px;color:#0f172a;'>{esc(v)}</td></tr>" for k, v in rows)
    return section("Activity by Module", f"<table width='100%' cellpadding='0' cellspacing='0'>{cells}</table>"
                   + note("Only data sources this client has are shown. Tokens, secrets and code contents are never included."), "#475569")


def build_html_report(report_type, time_from, time_to, stats, chart_src=""):
    from_date = parse_datetime(time_from).strftime("%B %d, %Y %H:%M UTC")
    to_date = parse_datetime(time_to).strftime("%B %d, %Y %H:%M UTC")
    end = parse_datetime(time_to)
    sections = []
    ids = {d["feed"]["id"] for d in stats["feeds"]}
    if stats["rows"]:
        sections.append(section("Security-Relevant Changes (branch-protection bypass, deletions, access and credential changes)", build_change_table(stats["rows"]), "#991b1b"))
    if stats["triage"]:
        sections.append(section("Top Issues to Triage: Open Vulnerability Alerts by Severity", build_triage_table(stats, end), "#d97706"))
    top = ""
    if not stats["rows"] and not stats["triage"] and ids:
        top = """
        <table width="100%" cellpadding="0" cellspacing="0" style="background:#ecfdf5;border:1px solid #a7f3d0;border-radius:8px;margin:14px 0;">
          <tr><td style="padding:15px 18px;color:#065f46;font-size:14px;font-weight:700;">
            No security-relevant changes and no open vulnerability alerts in this reporting period.
          </td></tr>
        </table>"""
    has_issue = any(d["state"] == "stale" for d in stats["feeds"]) or bool(stats["capped"])
    return f"""<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"></head>
<body style="margin:0;padding:0;background:#f8fafc;font-family:Arial,sans-serif;color:#334155;">
  <table width="100%" cellpadding="0" cellspacing="0"><tr><td align="center">
    <table width="100%" cellpadding="0" cellspacing="0" style="max-width:1100px;background:#f8fafc;">
      <tr><td style="background:#0d47a1;color:#fff;padding:16px 22px;">
        <div style="font-size:20px;font-weight:700;">{esc(ATHENA_NAME)} &mdash; {esc(report_type.title())} GitHub Report: {esc(period_label(report_type, time_from, time_to))}</div>
        <div style="font-size:12px;margin-top:5px;">Tenant: {esc(TENANT_NAME)} &nbsp;|&nbsp; {esc(report_type.title())} &nbsp;|&nbsp; Overall Risk: {esc(stats['risk'])}</div>
        <div style="font-size:12px;margin-top:4px;">{esc(from_date)} &mdash; {esc(to_date)}</div>
      </td></tr>
      <tr><td style="padding:16px 20px;">
        {build_key_metrics_html(stats)}
        {build_severity_row_html(stats)}
        {build_exec_summary_html(stats)}
        {build_glance_html(stats)}
        {build_trend_html(stats, chart_src) if chart_src else ''}
        {top}
        {''.join(sections)}
        {build_collection_html(stats) if has_issue else ''}
      </td></tr>
    </table>
  </td></tr></table>
</body>
</html>"""


def build_plain_report(report_type, time_from, time_to, stats):
    status, _ = platform_status(stats)
    end, m, p = parse_datetime(time_to), stats["metrics"], stats["previous"]
    lines = [f"{ATHENA_NAME} - {report_type.upper()} GITHUB REPORT: {period_label(report_type, time_from, time_to)}", f"Tenant: {TENANT_NAME}",
             f"Period: {time_from} to {time_to}", f"Overall Risk: {stats['risk']}", "", "KEY METRICS (vs previous period)"]
    for key, label, _c, _d in METRICS + [("actors", "Active People", "", ""), ("open_hc", "Open Critical / High", "", "")]:
        change = m[key] - p[key]
        lines.append(f"- {label}: {m[key]:,} ({'+' if change > 0 else ''}{change:,})")
    lines.append(f"- Platform Status: {status}")
    lines.extend(["", "EXECUTIVE SUMMARY - GITHUB CHANGES AND VULNERABILITIES", build_narrative(stats)])
    lines.append("Data sources: " + "; ".join(f"{d['feed']['label']} ({'collection problem' if d['state'] == 'stale' else 'active'})" for d in stats["feeds"]))
    for title, items in (("Key findings", build_key_findings(stats)), ("Positive observations", build_positive_observations(stats))):
        if items:
            lines.append(title + ":")
            lines.extend(f"- {i}" for i in items)
    lines.append("Recommendations:")
    recs = build_recommendations(stats)
    lines.extend(f"{i}. {item}" for i, item in enumerate(recs, 1)) if recs else lines.append("- No action is required for this period.")
    trend = stats["trend"]
    lines.extend(["", f"TREND (daily, {trend['days'][0]} to {trend['days'][-1]})", "Date: " + " ".join(d[5:] for d in trend["days"])])
    for key, label, _c, _d in METRICS:
        lines.append(f"{label}: " + " ".join(str(v) for v in trend["series"][key]))
    if stats["rows"]:
        lines.extend(["", "SECURITY-RELEVANT CHANGES"])
        for r in stats["rows"][:MAX_DETAIL_ROWS]:
            lines.append(f"- {format_timestamp(r['time'])} | {action_text(r['action'])} | {where(r)} | by {r['actor']} | Action: {required_action(r)}")
    if any(d["feed"]["id"] == "dependabot" for d in stats["feeds"]):
        lines.extend(["", "OPEN ALERTS BY SEVERITY (vs start of period)"] +
                     [f"- {k.title()}: {now:,} ({'+' if now > before else ''}{now - before:,})" for k, (now, before) in stats["sev_counts"].items()])
    if stats["triage"]:
        lines.extend(["", f"TOP {len(stats['triage'])} ISSUES TO TRIAGE (of {stats['open_total']:,} open; severity, then CVSS, then age)"])
        for i, a in enumerate(stats["triage"], 1):
            lines.append(f"{i}. {a['sev'].title()} | {a['repo']} | {a['package'] or 'N/A'}{' ' + a['cve'] if a['cve'] else ''} | {('fixed in ' + a['patched']) if a['patched'] else 'no fix yet'} | {age_days(a, end)} d | {a['url'] or '#' + str(a['number'])}")
    issues = health_issue_lines(stats)
    if issues:
        lines.extend(["", "LOG COLLECTION"] + [f"- {i}" for i in issues])
    lines.extend(["", f"Report version: {REPORT_VERSION}"])
    return "\n".join(lines)

# -----------------------------------------------------------------------------
# Output, delivery, entry point
# -----------------------------------------------------------------------------
def save_report_files(report_type, time_from, html_body, plain_body, chart_png=b""):
    os.makedirs(REPORT_OUTPUT_DIR, exist_ok=True)
    base = os.path.join(REPORT_OUTPUT_DIR, f"github_{report_type}_{parse_datetime(time_from).strftime('%Y%m%d')}")
    with open(f"{base}.html", "w", encoding="utf-8") as handle:
        handle.write(html_body)
    with open(f"{base}.txt", "w", encoding="utf-8") as handle:
        handle.write(plain_body)
    if chart_png:
        with open(f"{base}_trend.png", "wb") as handle:
            handle.write(chart_png)
    log(f"Saved GitHub report files: {base}.html, {base}.txt")


def send_email(recipients, subject, plain_body, html_body, chart_png=b""):
    try:
        if not recipients:
            raise RuntimeError("SMTP_RECIPIENT is not configured")
        if not SMTP_USERNAME or not SMTP_PASSWORD:
            raise RuntimeError("SMTP_USERNAME or SMTP_PASSWORD is not configured")
        message = EmailMessage()
        message["Subject"] = subject
        message["To"] = ", ".join(recipients)
        message["From"] = formataddr((f"{ATHENA_NAME} Reports", SMTP_FROM))
        message.set_content(plain_body)
        message.add_alternative(html_body, subtype="html")
        if chart_png:
            message.get_payload()[1].add_related(chart_png, "image", "png", cid="<trend>")
        server = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=30) if SMTP_USE_SSL else smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30)
        server.ehlo()
        if SMTP_USE_TLS and not SMTP_USE_SSL:
            server.starttls()
            server.ehlo()
        server.login(SMTP_USERNAME, SMTP_PASSWORD)
        server.send_message(message)
        server.quit()
        log(f"GitHub report sent successfully to {recipients}")
        return True
    except Exception as exc:
        log(f"Error sending GitHub report email: {exc}")
        return False


def generate_report(report_type, time_from, time_to, recipients):
    log(f"Generating {report_type} GitHub report from {time_from} to {time_to}")
    stats = collect_stats(time_from, time_to, report_type)
    if not stats["feeds"]:
        log("No GitHub data in the look-back period: nothing to report, no email sent")
        return True
    for d in stats["feeds"]:
        log(f"{d['feed']['label']}: {d['state']}")
    log(f"Events {stats['metrics']['events']}, security-relevant {stats['metrics']['sensitive']}, new alerts {stats['metrics']['opened']}, fixed {stats['metrics']['fixed']}, "
        f"open critical/high {stats['metrics']['open_hc']}, risk {stats['risk']}")
    chart_png = render_trend_png(stats["trend"])
    data_uri = "data:image/png;base64," + base64.b64encode(chart_png).decode("ascii")
    html_file = build_html_report(report_type, time_from, time_to, stats, data_uri)
    html_mail = build_html_report(report_type, time_from, time_to, stats, "cid:trend")
    plain_body = build_plain_report(report_type, time_from, time_to, stats)
    subject = f"[{TENANT_NAME}] Athena SOC {report_type.title()} GitHub Report - {period_label(report_type, time_from, time_to)}"
    delivered, saved = False, False
    if REPORT_GITHUB_SEND_EMAIL:
        delivered = send_email(recipients, subject, plain_body, html_mail, chart_png)
        if not delivered:
            log("Email delivery failed; saving a local copy of the generated GitHub report")
            save_report_files(report_type, time_from, html_file, plain_body, chart_png)
            saved = True
    else:
        log("REPORT_GITHUB_SEND_EMAIL=false; email delivery skipped")
    if REPORT_GITHUB_SAVE_OUTPUT and not saved:
        save_report_files(report_type, time_from, html_file, plain_body, chart_png)
    return delivered if REPORT_GITHUB_SEND_EMAIL else True


def resolve_period(args):
    if len(args) < 2:
        raise ValueError("Usage: reports_github.py <daily|weekly|monthly|custom> [start_time] [end_time]")
    report_type = args[1].lower()
    now = datetime.now(timezone.utc)
    spans = {"daily": 1, "weekly": 7, "monthly": 30}
    if report_type in spans:
        return (report_type, (now - timedelta(days=spans[report_type])).isoformat().replace("+00:00", "Z"),
                now.isoformat().replace("+00:00", "Z"))
    if report_type == "custom":
        if len(args) < 4:
            raise ValueError("Custom report requires: reports_github.py custom <start_time> <end_time>")
        start, end = parse_datetime(args[2]), parse_datetime(args[3])
        if not start or not end:
            raise ValueError("Custom start_time and end_time must be valid ISO-8601 timestamps")
        if start >= end:
            raise ValueError("Custom start_time must be earlier than end_time")
        return report_type, args[2], args[3]
    raise ValueError(f"Unknown report type: {report_type}")


def validate_runtime_configuration(recipients):
    if search is es_search and not ES_PASSWORD:
        raise ReportConfigurationError("ES_PASSWORD is not set")
    if not REPORT_GITHUB_SEND_EMAIL:
        return
    missing = [name for name, ok in (("SMTP_RECIPIENT", recipients), ("SMTP_USERNAME", SMTP_USERNAME), ("SMTP_PASSWORD", SMTP_PASSWORD)) if not ok]
    if missing:
        raise ReportConfigurationError("Missing required email configuration: " + ", ".join(missing))


def main(args):
    if not REPORT_GITHUB_ENABLED:
        log("REPORT_GITHUB_ENABLED=false; skipping GitHub report")
        return 0
    try:
        report_type, time_from, time_to = resolve_period(args)
        validate_runtime_configuration(SMTP_RECIPIENT)
        log(f"GitHub report version: {REPORT_VERSION}")
        success = generate_report(report_type, time_from, time_to, SMTP_RECIPIENT)
    except (ReportConfigurationError, ReportDataError, ValueError) as exc:
        log(f"GitHub report aborted: {exc}")
        return 1
    if not success:
        log("GitHub report generation or delivery did not complete successfully")
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except Exception as exc:
        log(f"Unhandled exception: {exc}")
        sys.exit(1)
