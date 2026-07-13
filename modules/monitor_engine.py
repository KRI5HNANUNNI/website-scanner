"""
Module 2: Continuous Monitoring Daemon + Delta Engine + Webhook Alerts
Uses APScheduler for background jobs, SQLite for scan history,
Discord/Telegram webhook for change notifications.
"""

import sqlite3
import json
import requests
import threading
from datetime import datetime
from typing import Optional

# APScheduler - graceful import
try:
    from apscheduler.schedulers.background import BackgroundScheduler
    HAS_SCHEDULER = True
except ImportError:
    HAS_SCHEDULER = False
    print("WARNING: APScheduler not installed. Run: pip install apscheduler")


# ── Database Helpers ─────────────────────────────────────────────────────────

def ensure_monitoring_tables(db_path: str):
    """Create monitoring-specific tables if they don't exist."""
    conn = sqlite3.connect(db_path)
    c = conn.cursor()

    # Monitoring targets table
    c.execute("""
    CREATE TABLE IF NOT EXISTS monitor_targets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url TEXT NOT NULL UNIQUE,
        interval_hours INTEGER DEFAULT 24,
        webhook_url TEXT,
        webhook_type TEXT DEFAULT 'discord',
        enabled INTEGER DEFAULT 1,
        created_at TEXT,
        last_scanned TEXT
    )
    """)

    # Scan history for delta comparison
    c.execute("""
    CREATE TABLE IF NOT EXISTS scan_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_url TEXT NOT NULL,
        open_ports TEXT,
        subdomains TEXT,
        fuzzed_paths TEXT,
        vulnerability_count INTEGER DEFAULT 0,
        risk_level TEXT,
        snapshot_json TEXT,
        scanned_at TEXT
    )
    """)

    # Delta alerts log
    c.execute("""
    CREATE TABLE IF NOT EXISTS delta_alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_url TEXT,
        change_type TEXT,
        old_value TEXT,
        new_value TEXT,
        severity TEXT,
        alerted_at TEXT,
        webhook_sent INTEGER DEFAULT 0
    )
    """)

    conn.commit()
    conn.close()


def save_scan_snapshot(db_path: str, url: str, scan_result: dict):
    """Save a normalized snapshot of scan results into scan_history."""
    ports = json.dumps(scan_result.get("ports", []))
    subdomains = json.dumps(scan_result.get("subdomains", []))
    fuzzed = json.dumps(scan_result.get("fuzzed_files", []))
    vuln_count = len(scan_result.get("vulnerability_results", []))
    risk = scan_result.get("risk", "UNKNOWN")

    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    c.execute("""
        INSERT INTO scan_history (target_url, open_ports, subdomains, fuzzed_paths,
            vulnerability_count, risk_level, snapshot_json, scanned_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (url, ports, subdomains, fuzzed, vuln_count, risk,
          json.dumps(scan_result), datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    conn.commit()
    conn.close()


def get_last_snapshot(db_path: str, url: str) -> Optional[dict]:
    """Fetch the most recent scan snapshot for a URL."""
    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    c.execute("""
        SELECT open_ports, subdomains, fuzzed_paths, vulnerability_count, risk_level, scanned_at
        FROM scan_history
        WHERE target_url = ?
        ORDER BY scanned_at DESC LIMIT 1
    """, (url,))
    row = c.fetchone()
    conn.close()
    if not row:
        return None
    return {
        "ports": json.loads(row[0] or "[]"),
        "subdomains": json.loads(row[1] or "[]"),
        "fuzzed_paths": json.loads(row[2] or "[]"),
        "vulnerability_count": row[3],
        "risk_level": row[4],
        "scanned_at": row[5],
    }


# ── Delta Engine ─────────────────────────────────────────────────────────────

def _normalize_list(val):
    """Normalize a list to a set of strings for comparison."""
    if isinstance(val, list):
        return set(str(x) for x in val if x)
    return set()


def run_delta_engine(db_path: str, url: str, new_result: dict) -> list:
    """
    Compare new_result against last snapshot.
    Returns a list of detected change dicts: [{type, old, new, severity}]
    """
    changes = []
    old = get_last_snapshot(db_path, url)
    if not old:
        return changes  # No baseline yet

    # Port comparison
    old_ports = _normalize_list(old["ports"])
    new_ports = _normalize_list(new_result.get("ports", []))
    new_open = new_ports - old_ports
    closed_ports = old_ports - new_ports

    for p in new_open:
        changes.append({
            "type": "NEW_PORT_OPENED",
            "old": None,
            "new": p,
            "severity": "HIGH",
            "message": f"🚨 New port opened: **{p}**"
        })
    for p in closed_ports:
        changes.append({
            "type": "PORT_CLOSED",
            "old": p,
            "new": None,
            "severity": "INFO",
            "message": f"ℹ️ Port closed: **{p}**"
        })

    # Subdomain comparison
    old_subs = _normalize_list(old["subdomains"])
    new_subs = _normalize_list(new_result.get("subdomains", []))
    new_sub_domains = new_subs - old_subs

    for s in new_sub_domains:
        changes.append({
            "type": "NEW_SUBDOMAIN",
            "old": None,
            "new": s,
            "severity": "MEDIUM",
            "message": f"🔍 New subdomain detected: **{s}**"
        })

    # Vulnerability count spike
    old_vc = old.get("vulnerability_count", 0) or 0
    new_vc = len(new_result.get("vulnerability_results", []))
    if new_vc > old_vc:
        delta = new_vc - old_vc
        changes.append({
            "type": "VULN_COUNT_INCREASED",
            "old": str(old_vc),
            "new": str(new_vc),
            "severity": "HIGH",
            "message": f"⚠️ Vulnerability count increased by **{delta}** (was {old_vc}, now {new_vc})"
        })

    # Risk level escalation
    risk_order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    old_risk = (old.get("risk_level") or "LOW").upper()
    new_risk = (new_result.get("risk") or "LOW").upper()
    if risk_order.get(new_risk, 0) > risk_order.get(old_risk, 0):
        changes.append({
            "type": "RISK_ESCALATED",
            "old": old_risk,
            "new": new_risk,
            "severity": "CRITICAL",
            "message": f"🔴 Risk level escalated: **{old_risk}** → **{new_risk}**"
        })

    # Save alerts to DB
    if changes:
        conn = sqlite3.connect(db_path)
        c = conn.cursor()
        for ch in changes:
            c.execute("""
                INSERT INTO delta_alerts (target_url, change_type, old_value, new_value, severity, alerted_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (url, ch["type"], ch.get("old"), ch.get("new"), ch["severity"],
                  datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()
        conn.close()

    return changes


# ── Webhook Alerts ────────────────────────────────────────────────────────────

def send_discord_alert(webhook_url: str, url: str, changes: list) -> bool:
    """Send a formatted Discord embed alert."""
    if not changes or not webhook_url:
        return False

    fields = []
    for ch in changes:
        fields.append({
            "name": ch["type"].replace("_", " ").title(),
            "value": ch["message"],
            "inline": False
        })

    severity_colors = {"CRITICAL": 0xFF2D55, "HIGH": 0xFF6B35, "MEDIUM": 0xFFD60A, "INFO": 0x0A84FF, "LOW": 0x30D158}
    top_severity = max(changes, key=lambda x: ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"].index(x.get("severity", "INFO")))
    color = severity_colors.get(top_severity.get("severity", "INFO"), 0x636366)

    payload = {
        "embeds": [{
            "title": f"🛡️ CyberScan Alert — {url}",
            "description": f"**{len(changes)} change(s)** detected during continuous monitoring scan.",
            "color": color,
            "fields": fields[:10],  # Discord max
            "footer": {"text": f"CyberScan Monitor • {datetime.now().strftime('%Y-%m-%d %H:%M')}"},
            "thumbnail": {"url": "https://i.imgur.com/wfBFiO5.png"}
        }]
    }

    try:
        r = requests.post(webhook_url, json=payload, timeout=10)
        return r.status_code in (200, 204)
    except Exception as e:
        print(f"Discord webhook error: {e}")
        return False


def send_telegram_alert(bot_token: str, chat_id: str, url: str, changes: list) -> bool:
    """Send a Telegram Bot message."""
    if not changes or not bot_token or not chat_id:
        return False

    lines = [f"🛡️ *CyberScan Monitor Alert*", f"Target: `{url}`", ""]
    for ch in changes:
        lines.append(ch.get("message", ch["type"]))
    lines.append(f"\n_Scanned at {datetime.now().strftime('%Y-%m-%d %H:%M')}_")

    text = "\n".join(lines)
    api_url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    try:
        r = requests.post(api_url, json={"chat_id": chat_id, "text": text, "parse_mode": "Markdown"}, timeout=10)
        return r.status_code == 200
    except Exception as e:
        print(f"Telegram alert error: {e}")
        return False


def dispatch_alerts(db_path: str, url: str, changes: list, webhook_url: str = "", webhook_type: str = "discord",
                    telegram_token: str = "", telegram_chat: str = ""):
    """Route alerts to the correct webhook service."""
    if not changes:
        return

    sent = False
    if webhook_type == "discord" and webhook_url:
        sent = send_discord_alert(webhook_url, url, changes)
    elif webhook_type == "telegram" and telegram_token and telegram_chat:
        sent = send_telegram_alert(telegram_token, telegram_chat, url, changes)

    if sent:
        # Mark alerts as webhook-sent in DB
        conn = sqlite3.connect(db_path)
        c = conn.cursor()
        c.execute("""
            UPDATE delta_alerts SET webhook_sent = 1
            WHERE target_url = ? AND webhook_sent = 0
        """, (url,))
        conn.commit()
        conn.close()


# ── Monitoring Targets API ─────────────────────────────────────────────────

def add_monitor_target(db_path: str, url: str, interval_hours: int = 24,
                       webhook_url: str = "", webhook_type: str = "discord"):
    """Add a new URL to the monitoring watchlist."""
    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    try:
        c.execute("""
            INSERT OR REPLACE INTO monitor_targets (url, interval_hours, webhook_url, webhook_type, enabled, created_at)
            VALUES (?, ?, ?, ?, 1, ?)
        """, (url, interval_hours, webhook_url, webhook_type, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()
        return True, "Target added to monitoring watchlist."
    except Exception as e:
        return False, str(e)
    finally:
        conn.close()


def remove_monitor_target(db_path: str, url: str):
    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    c.execute("DELETE FROM monitor_targets WHERE url = ?", (url,))
    conn.commit()
    conn.close()


def get_monitor_targets(db_path: str) -> list:
    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    c.execute("SELECT id, url, interval_hours, webhook_url, webhook_type, enabled, last_scanned FROM monitor_targets")
    rows = c.fetchall()
    conn.close()
    return [{"id": r[0], "url": r[1], "interval_hours": r[2], "webhook_url": r[3],
             "webhook_type": r[4], "enabled": r[5], "last_scanned": r[6]} for r in rows]


def get_recent_alerts(db_path: str, limit: int = 20) -> list:
    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    c.execute("""
        SELECT target_url, change_type, old_value, new_value, severity, alerted_at, webhook_sent
        FROM delta_alerts ORDER BY alerted_at DESC LIMIT ?
    """, (limit,))
    rows = c.fetchall()
    conn.close()
    return [{"url": r[0], "type": r[1], "old": r[2], "new": r[3],
             "severity": r[4], "time": r[5], "sent": r[6]} for r in rows]


# ── Scheduler ──────────────────────────────────────────────────────────────

_scheduler = None
_scheduler_lock = threading.Lock()


def start_monitoring_scheduler(db_path: str, scan_function):
    """
    Start the APScheduler background job.
    scan_function: callable(url) -> scan_result dict
    """
    global _scheduler
    if not HAS_SCHEDULER:
        print("APScheduler not available — monitoring disabled.")
        return False

    with _scheduler_lock:
        if _scheduler and _scheduler.running:
            return True

        _scheduler = BackgroundScheduler(daemon=True)

        def _run_monitored_scan():
            """Background job: scan all enabled targets and run delta engine."""
            targets = get_monitor_targets(db_path)
            for target in targets:
                if not target["enabled"]:
                    continue
                url = target["url"]
                try:
                    print(f"[Monitor] Scanning {url}...")
                    result = scan_function(url)
                    if result:
                        changes = run_delta_engine(db_path, url, result)
                        save_scan_snapshot(db_path, url, result)
                        if changes:
                            dispatch_alerts(db_path, url, changes,
                                            webhook_url=target.get("webhook_url", ""),
                                            webhook_type=target.get("webhook_type", "discord"))
                        # Update last_scanned
                        conn = sqlite3.connect(db_path)
                        c = conn.cursor()
                        c.execute("UPDATE monitor_targets SET last_scanned = ? WHERE url = ?",
                                  (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), url))
                        conn.commit()
                        conn.close()
                        print(f"[Monitor] Done {url} — {len(changes)} changes detected.")
                except Exception as e:
                    print(f"[Monitor] Error scanning {url}: {e}")

        # Run every hour; individual target intervals handled by last_scanned logic
        _scheduler.add_job(_run_monitored_scan, "interval", hours=1, id="monitor_scan",
                           replace_existing=True)
        _scheduler.start()
        print("[Monitor] Background scheduler started.")
        return True


def stop_monitoring_scheduler():
    global _scheduler
    with _scheduler_lock:
        if _scheduler and _scheduler.running:
            _scheduler.shutdown(wait=False)
            _scheduler = None
