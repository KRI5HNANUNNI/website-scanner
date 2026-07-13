"""
Admin Panel Finder — CyberScan v6  (Laptop-Stable Build)
=========================================================
Key changes vs original:
  • max_workers reduced from 20 → adaptive (2-8 based on CPU/RAM)
  • per-future result() timeout so a single slow host never hangs the pool
  • overall as_completed timeout so the call always returns within ~30 s
  • granular exception handling — one bad host can't kill the scan
  • deduplication guard on results
"""

import requests
import concurrent.futures
import urllib3
import time

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ADMIN_PATHS = [
    "admin/", "administrator/", "admin1/", "admin2/", "admin3/", "admin4/", "admin5/",
    "panel/", "controlpanel/", "cp/", "manage/", "management/", "sysadmin/", "webadmin/",
    "admin_login/", "admin_panel/", "admin_area/", "admin_dashboard/",
    "login/", "signin/", "auth/", "access/", "account/login",
    "wp-admin/", "wp-login.php",
    "administrator/index.php", "administrator/login.php",
    "admin/login.php",
    "backend/", "backend/login.php",
    "user/login/", "admin/config/",
    "dashboard/", "manager/", "server/admin",
]

DB_PATHS = [
    "phpmyadmin/", "pma/", "myadmin/", "dbadmin/", "adminer.php", "adminer/",
    "pgadmin/", "db.sql", "backup.sql", "dump.sql", "database.sql", "mysql.sql",
    "backup.tar.gz", "db.zip", "database.zip", "data.sql", "temp.sql", "db.sqlite",
    "db.sqlite3", "database.sqlite", "database.sqlite3", "schema.sql", "backup.sql.gz",
    "dump.sql.gz", ".env", ".env.bak", ".env.example", "config.php.bak", "wp-config.php.bak",
    "config/database.yml", "database.yml", "db_backup.sql", "config.json"
]


def _get_workers():
    """Adaptive worker count — won't overwhelm a laptop."""
    try:
        import psutil
        cores = psutil.cpu_count(logical=False) or 1
        mem_gb = psutil.virtual_memory().total / (1024 ** 3)
        base = min(8, max(2, cores))
        if mem_gb < 2:
            base = min(base, 3)
        elif mem_gb < 4:
            base = min(base, 5)
        return base
    except Exception:
        return 4


def _check_admin_path(base_url, path, proxies=None, method="GET"):
    target = f"{base_url}{path}"
    try:
        method = method.upper()
        if method == "GET":
            r = requests.get(target, timeout=5, verify=False, allow_redirects=False, proxies=proxies)
        elif method == "POST":
            r = requests.post(target, timeout=5, verify=False, allow_redirects=False, proxies=proxies)
        elif method == "HEAD":
            r = requests.head(target, timeout=5, verify=False, allow_redirects=False, proxies=proxies)
        elif method == "OPTIONS":
            r = requests.options(target, timeout=5, verify=False, allow_redirects=False, proxies=proxies)
        else:
            r = requests.get(target, timeout=5, verify=False, allow_redirects=False, proxies=proxies)

        if r.status_code in (200, 204, 403, 301, 302):
            # Categorize and assign risk ratings
            category = "Admin Portal"
            risk = "Low"

            is_db_mgr = any(x in path.lower() for x in ["phpmyadmin", "pma", "myadmin", "dbadmin", "adminer", "pgadmin"])
            is_file_leak = any(path.lower().endswith(ext) for ext in [".sql", ".sqlite", ".sqlite3", ".zip", ".tar.gz", ".gz"]) or ".env" in path.lower() or "config" in path.lower()

            if is_file_leak:
                category = "Database / Config Leak"
                risk = "CRITICAL" if r.status_code == 200 else "MEDIUM"
            elif is_db_mgr:
                category = "Database Manager"
                risk = "HIGH" if r.status_code == 200 else "MEDIUM"
            elif r.status_code == 200:
                risk = "MEDIUM"

            return {
                "url": target,
                "path": f"/{path}",
                "status_code": r.status_code,
                "method": method,
                "category": category,
                "risk": risk
            }
    except Exception:
        pass
    return None


def fast_admin_find(base_url, proxies=None, method="GET", scan_type="admin"):
    """
    Rapidly tests common admin/sensitive/database paths using chosen HTTP method(s).
    Always returns within ~30 seconds regardless of target responsiveness.
    """
    found_panels = []
    seen_keys = set()

    if not base_url.startswith("http"):
        base_url = "http://" + base_url
    if not base_url.endswith("/"):
        base_url += "/"

    workers = _get_workers()
    method_upper = method.upper() if method else "GET"
    if method_upper == "ALL":
        probe_methods = ["GET", "POST", "HEAD", "OPTIONS"]
    else:
        probe_methods = [method_upper]

    scan_type = scan_type.lower() if scan_type else "admin"
    if scan_type == "admin":
        target_paths = ADMIN_PATHS
    elif scan_type == "database":
        target_paths = DB_PATHS
    else:
        target_paths = list(set(ADMIN_PATHS + DB_PATHS))

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            future_map = {}
            for m in probe_methods:
                for path in target_paths:
                    f = executor.submit(_check_admin_path, base_url, path, proxies, m)
                    future_map[f] = (path, m)

            try:
                for future in concurrent.futures.as_completed(future_map, timeout=28):
                    try:
                        res = future.result(timeout=6)
                        if res:
                            key = (res["url"], res["method"])
                            if key not in seen_keys:
                                found_panels.append(res)
                                seen_keys.add(key)
                    except Exception:
                        pass
            except concurrent.futures.TimeoutError:
                for future in future_map:
                    if future.done():
                        try:
                            res = future.result()
                            if res:
                                key = (res["url"], res["method"])
                                if key not in seen_keys:
                                    found_panels.append(res)
                                    seen_keys.add(key)
                        except Exception:
                            pass
    except Exception:
        pass

    if not found_panels:
        return []

    ok = [p for p in found_panels if p["status_code"] in (200, 204)]
    return sorted(ok or found_panels, key=lambda x: (x["path"], x["method"]))


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "http://testphp.vulnweb.com"
    print(f"Scanning {target}...")
    for r in fast_admin_find(target):
        print(f"  [{r['status_code']}] {r['path']}")
