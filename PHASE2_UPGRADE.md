# Phase 2 Upgrade — Advanced Cyber Security Framework

## New Files Added

### Backend Modules (`modules/`)
| File | Purpose |
|------|---------|
| `topology_builder.py` | Converts scan JSON → Vis.js node/edge graph data |
| `monitor_engine.py` | APScheduler daemon, SQLite snapshots, delta engine, Discord/Telegram webhooks |
| `attack_chain_engine.py` | 12-rule heuristic engine mapping vulnerability combos to attack paths |
| `report_generator.py` | Jinja2 → WeasyPrint PDF generator (3-page executive report) |

### New Templates
| File | Purpose |
|------|---------|
| `templates/topology.html` | Full-page interactive Vis.js force-directed graph |

---

## New API Routes (app.py)

| Method | Route | Description |
|--------|-------|-------------|
| GET | `/api/topology/<scan_id>` | Returns force-graph JSON for Vis.js |
| GET | `/topology/<scan_id>` | Renders full topology graph page |
| GET | `/api/attack_chains/<scan_id>` | Runs rule engine, returns chained threats |
| GET | `/generate_report/<scan_id>` | Downloads PDF report (or HTML preview with `?format=html`) |
| GET | `/api/monitor/targets` | List all watchlist targets |
| POST | `/api/monitor/add` | Add URL to monitor watchlist |
| POST | `/api/monitor/remove` | Remove URL from watchlist |
| GET | `/api/monitor/alerts` | Fetch delta change alerts |
| POST | `/api/monitor/snapshot/<scan_id>` | Save scan baseline for delta comparison |
| POST | `/api/monitor/test_webhook` | Send test Discord/Telegram alert |

---

## New Database Tables

```sql
-- Monitoring targets watchlist
CREATE TABLE monitor_targets (
    id, url, interval_hours, webhook_url, webhook_type, enabled, created_at, last_scanned
);

-- Scan baseline snapshots for delta comparison
CREATE TABLE scan_history (
    id, target_url, open_ports, subdomains, fuzzed_paths,
    vulnerability_count, risk_level, snapshot_json, scanned_at
);

-- Detected changes log
CREATE TABLE delta_alerts (
    id, target_url, change_type, old_value, new_value,
    severity, alerted_at, webhook_sent
);
```

---

## Installation

```bash
pip install weasyprint apscheduler jinja2
```

> WeasyPrint requires system libraries on Linux:
> ```bash
> apt-get install libpango-1.0-0 libpangocairo-1.0-0 libcairo2
> ```

---

## Attack Chain Rules Reference

| ID | Name | Triggers |
|----|------|---------|
| ATO-001 | Account Takeover | Admin panel found + JWT cracked |
| DBX-001 | DB Extraction | WAF bypassed + SQLi confirmed |
| SH-001 | Session Hijack | XSS + insecure cookies |
| DBX-002 | Exposed DB | DB port open to internet |
| INFO-001 | Sensitive Files | `.env`/`.git`/`config` in fuzzer results |
| ATO-002 | Default Creds + Admin | Default creds found + admin panel |
| AUTH-001 | JWT alg:none | JWT accepts `none` algorithm |
| CVE-001 | Vulnerable CMS | Known CMS + CVEs detected |
| MIM-001 | MITM + Exploit | No HTTPS + XSS/SQLi |
| TLS-001 | Weak TLS | Deprecated TLS + CVEs |
| BF-001 | SSH Brute Force | Port 22 open + default creds |
| KC-001 | Full Kill Chain | WAF bypass + SQLi + Admin panel |

---

## UI Integration Points

- **Dashboard (`/`)**: After any scan, the Threat Map panel shows TOPOLOGY, PDF REPORT, and ADD TO MONITOR buttons. Below the AI Analysis panel, the Attack Chain panel auto-loads and displays colour-coded threat cards.
- **History (`/history`)**: Every row now has TOPO, PDF, and HTML action buttons.
- **Monitoring (`/monitoring`)**: Two new sections — Watchlist (managed targets) and Delta Alerts table.
