"""
recon.py — CyberScan reconnaissance engine
Light scan:  parallel burst, aggressive timeouts (~5-8s total)
Deep scan:   full enumeration, all checks, banner grabbing (~30-60s)
"""

import requests, re, socket, ssl, dns.resolver, dns.zone, dns.query
from requests.adapters import HTTPAdapter
import concurrent.futures, time, logging
from typing import Dict, List, Optional
from urllib.parse import urlparse
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

try:
    import socks; HAS_SOCKS = True
except ImportError:
    HAS_SOCKS = False

logging.basicConfig(level=logging.WARNING)
logger = logging.getLogger(__name__)

_recon_session = requests.Session()
_recon_adapter = HTTPAdapter(pool_connections=100, pool_maxsize=100)
_recon_session.mount('http://', _recon_adapter)
_recon_session.mount('https://', _recon_adapter)

_DNS_CACHE: Dict[str, str] = {}
_IP_CACHE:  Dict[str, str] = {}

# ── Common fingerprints ───────────────────────────────────────────────────────
WAF_SIGS = {
    "Cloudflare":  ["cloudflare", "cf-ray"],
    "AWS WAF":     ["awselb", "awsalb", "x-amzn"],
    "Akamai":      ["akamai", "x-akamai"],
    "Sucuri":      ["sucuri", "x-sucuri"],
    "Incapsula":   ["incapsula", "visid_incap"],
    "ModSecurity": ["mod_security", "naxsi"],
    "F5 BIG-IP":   ["f5", "bigip", "x-wa-info"],
    "Barracuda":   ["barracuda"],
    "Imperva":     ["imperva"],
    "Fortinet":    ["fortigate", "fortiweb"],
}

SEC_HEADERS = {
    "Strict-Transport-Security": "HSTS",
    "Content-Security-Policy":   "CSP",
    "X-Frame-Options":           "Clickjacking",
    "X-Content-Type-Options":    "MIME-Sniff",
    "X-XSS-Protection":          "XSS-Filter",
    "Referrer-Policy":           "Referrer",
    "Permissions-Policy":        "Feature-Policy",
}

CMS_SIGS = {
    "WordPress":   ["wp-content","wp-includes","wp-json","wordpress"],
    "Joomla":      ["joomla","/components/com_"],
    "Drupal":      ["drupal","sites/default/files","/misc/drupal.js"],
    "Shopify":     ["cdn.shopify.com","shopify","shopifycdn"],
    "Magento":     ["magento","mage/cookies.js"],
    "Ghost":       ["ghost","ghost-gs"],
    "Wix":         ["wix.com","wixstatic"],
    "Squarespace": ["squarespace.com","squarespace-cdn"],
    "Next.js":     ["_next/static","__next"],
    "Gatsby":      ["___gatsby"],
}

_PORT_SVC = {
    21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",
    143:"IMAP",443:"HTTPS",445:"SMB",3306:"MySQL",3389:"RDP",5432:"PostgreSQL",
    5900:"VNC",6379:"Redis",8080:"HTTP-ALT",8443:"HTTPS-ALT",27017:"MongoDB",
    9200:"Elasticsearch",1521:"Oracle",
}

# ── IP / DNS ─────────────────────────────────────────────────────────────────
def check_ip(hostname: str) -> str:
    if hostname in _IP_CACHE: return _IP_CACHE[hostname]
    try:
        ip = socket.gethostbyname(hostname)
        _IP_CACHE[hostname] = ip; return ip
    except Exception: return "Unresolved"

def check_dns(hostname: str) -> str:
    if hostname in _DNS_CACHE: return _DNS_CACHE[hostname]
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", hostname):
        try:
            name, _, _ = socket.gethostbyaddr(hostname)
            res = f"{hostname} ({name})"
        except Exception:
            res = hostname
        _DNS_CACHE[hostname] = res
        return res
    try:
        answers = dns.resolver.resolve(hostname, "A", lifetime=4)
        r = ", ".join(str(a) for a in answers)
        _DNS_CACHE[hostname] = r; return r
    except dns.resolver.NXDOMAIN: return "NXDOMAIN"
    except dns.resolver.Timeout:  return "Timeout"
    except Exception:             return "Unavailable"

def advanced_dns_lookup(hostname: str) -> dict:
    out = {}
    for rtype in ("A","AAAA","MX","NS","TXT","SOA"):
        try:
            out[rtype] = [str(r).strip('"') for r in dns.resolver.resolve(hostname, rtype, lifetime=4)]
        except Exception:
            out[rtype] = []
    return out

def dns_zone_transfer(hostname: str) -> list:
    results = []
    try:
        for ns in dns.resolver.resolve(hostname, "NS"):
            ns_s = str(ns)
            try:
                zone = dns.zone.from_xfr(dns.query.xfr(ns_s, hostname, timeout=3))
                if zone:
                    results.append(f"[VULNERABLE] Zone transfer OK: {ns_s}")
                    for name in zone.nodes: results.append(f"  {name}.{hostname}")
                    break
            except Exception:
                results.append(f"Protected: {ns_s}")
    except Exception as e:
        results.append(f"NS lookup failed: {e}")
    return results

# ── HTTP info ─────────────────────────────────────────────────────────────────
def check_http_info(url: str, proxies: Optional[Dict] = None,
                    timeout: float = 5) -> Dict:
    default = {
        "status":"N/A","server":"Unknown","response_time":"N/A",
        "technology":"Unknown","security":"Unknown","waf":"None Detected",
        "cookies_secure":"Unknown","redirect_https":"Unknown","headers":{}
    }
    try:
        t0 = time.time()
        r = _recon_session.get(url, timeout=timeout, verify=False, proxies=proxies,
                         allow_redirects=True,
                         headers={"User-Agent":"Mozilla/5.0 CyberScan/5.0"})
        rt = round(time.time()-t0, 3)

        # WAF
        h_str = str(r.headers).lower()
        waf = "None Detected"
        for name, sigs in WAF_SIGS.items():
            if any(s in h_str for s in sigs):
                waf = name; break

        # Cookies
        cookie_issues = []
        if "set-cookie" in r.headers:
            cv = r.headers.get("set-cookie","").lower()
            if "httponly" not in cv: cookie_issues.append("No HttpOnly")
            if "secure"   not in cv: cookie_issues.append("No Secure")
            if "samesite" not in cv: cookie_issues.append("No SameSite")
        cookies_secure = "Yes" if not cookie_issues else f"Issues: {', '.join(cookie_issues)}"

        # Security headers
        present = [v for h,v in SEC_HEADERS.items() if h in r.headers]
        n = len(present)
        sec = f"Strong ({n}/7)" if n>=4 else f"Moderate ({n}/7)" if n>=2 else f"Weak ({n}/7)"

        # Technology
        tech_parts = []
        if r.headers.get("X-Powered-By"):    tech_parts.append(r.headers["X-Powered-By"])
        if r.headers.get("X-AspNet-Version"): tech_parts.append("ASP.NET "+r.headers["X-AspNet-Version"])
        if r.headers.get("X-Generator"):      tech_parts.append(r.headers["X-Generator"])
        tech = ", ".join(tech_parts) or "Unknown"

        return {
            "status":         r.status_code,
            "server":         r.headers.get("Server","Unknown"),
            "response_time":  rt,
            "technology":     tech,
            "security":       sec,
            "waf":            waf,
            "cookies_secure": cookies_secure,
            "redirect_https": "Yes" if r.url.startswith("https") else "No",
            "headers":        dict(r.headers),
            "present_security_headers": present,
        }
    except requests.exceptions.Timeout:
        default["status"] = "Timeout"; return default
    except requests.exceptions.ConnectionError:
        default["status"] = "Connection Failed"; return default
    except Exception: return default

# ── SSL / TLS ─────────────────────────────────────────────────────────────────
def check_ssl(hostname: str, timeout: float = 5) -> Dict:
    default = {"issuer":"N/A","expiry":"N/A","tls":"N/A","cipher":"Unknown",
               "certificate_valid":False,"days_until_expiry":None,"subject":"Unknown","san":[]}
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        try:
            with socket.create_connection((hostname, 443), timeout=timeout) as s:
                with ctx.wrap_socket(s, server_hostname=hostname) as ss:
                    cert   = ss.getpeercert()
                    ver    = ss.version()
                    cipher = ss.cipher()
        except Exception:
            # Fallback to CERT_NONE if validation fails (e.g. self-signed or expired certs)
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((hostname, 443), timeout=timeout) as s:
                with ctx.wrap_socket(s, server_hostname=hostname) as ss:
                    cert   = ss.getpeercert()
                    ver    = ss.version()
                    cipher = ss.cipher()

        issuer = dict(x[0] for x in cert.get("issuer", ())) if cert else {}
        subject = dict(x[0] for x in cert.get("subject", ())) if cert else {}
        not_after = cert.get("notAfter", "") if cert else ""
        expiry_str = "Unknown"
        days = None
        if not_after:
            from datetime import datetime
            try:
                ed = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days = (ed - datetime.now()).days
                expiry_str = f"{not_after} ({days}d)"
            except Exception:
                expiry_str = not_after
        san = [n[1] for n in cert.get("subjectAltName", [])] if cert else []
        ci = f"{cipher[0]} ({cipher[2]}b)" if cipher else "Unknown"
        return {
            "issuer": issuer.get("organizationName", issuer.get("commonName", "Unknown")),
            "expiry": expiry_str,
            "tls":    ver,
            "cipher": ci,
            "certificate_valid": days is None or days > 0,
            "days_until_expiry": days,
            "subject": subject.get("commonName", hostname),
            "san":    san,
        }
    except socket.timeout:    default["tls"]="Timeout";   return default
    except ssl.SSLError as e: default["tls"]=f"SSLError"; return default
    except Exception:         return default

# ── Port scanner ──────────────────────────────────────────────────────────────
def _scan_port(hostname: str, port: int, timeout: float) -> Optional[str]:
    try:
        s = socket.socket()
        s.settimeout(timeout)
        if s.connect_ex((hostname, port)) == 0:
            svc = _PORT_SVC.get(port,"Unknown")
            s.close()
            return f"{port} ({svc})"
        s.close()
    except Exception: pass
    return None

def check_ports(hostname: str, timeout: float = 0.6) -> list:
    """Light scan: only the 10 most common ports, fast timeout."""
    ports = [21,22,25,53,80,110,143,443,3306,8080]
    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        fs = {ex.submit(_scan_port, hostname, p, timeout): p for p in ports}
        for f in concurrent.futures.as_completed(fs):
            r = f.result()
            if r: found.append(r)
    return found

def advanced_port_scan(hostname: str, scan_type: str = "top100",
                        max_threads: int = 120, timeout: float = 0.5) -> list:
    """Deep scan: configurable range, banner grabbing, 120 threads."""
    if   scan_type == "top100":  ports = sorted(set(list(_PORT_SVC.keys())+list(range(1,100))))
    elif scan_type == "top1000": ports = list(range(1,1001))
    elif scan_type == "all":     ports = list(range(1,65536))
    else:                        ports = sorted(set(list(_PORT_SVC.keys())+list(range(1,100))))

    open_ports = []

    def _fast(port):
        try:
            s = socket.socket(); s.settimeout(timeout)
            if s.connect_ex((hostname,port)) == 0:
                s.close(); return port
            s.close()
        except Exception: pass
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as ex:
        for port in [f.result() for f in concurrent.futures.as_completed(
                        {ex.submit(_fast,p):p for p in ports})]:
            if port is None: continue
            svc = _PORT_SVC.get(port,"Unknown")
            banner = ""
            try:
                s = socket.socket(); s.settimeout(0.6)
                s.connect((hostname,port))
                if port in (80,8080,8443):
                    s.sendall(b"HEAD / HTTP/1.1\r\nHost: "+hostname.encode()+b"\r\nConnection: close\r\n\r\n")
                raw = s.recv(256).decode("utf-8","ignore").strip()
                if raw:
                    for ln in raw.split("\n"):
                        if any(k in ln.lower() for k in ("server:","ssh-","ftp")):
                            banner = f" [{ln.strip()[:60]}]"; break
                s.close()
            except Exception: pass
            open_ports.append({"port":port,"service":svc,"banner":banner})

    return sorted(open_ports, key=lambda x: x["port"])

# ── Subdomain enumeration ──────────────────────────────────────────────────────
def enumerate_subdomains(hostname: str, proxies=None, max_results: int = 20,
                          deep: bool = False) -> list:
    subs: set = set()
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", hostname):
        return ["N/A for IP"]
    parts = hostname.split(".")
    base  = ".".join(parts[-2:]) if len(parts)>2 else hostname

    # crt.sh (CT logs)
    try:
        r = requests.get(f"https://crt.sh/?q=%25.{base}&output=json",
                         timeout=5, proxies=proxies)
        if r.status_code == 200:
            for e in r.json()[:60]:
                for s in e.get("name_value","").split("\n"):
                    s = s.strip()
                    if s and not s.startswith("*") and s != base:
                        subs.add(s)
                        if len(subs) >= max_results: break
    except Exception: pass

    # Brute-force common prefixes (deep: more, light: fewer)
    prefixes = (
        ["www","mail","ftp","admin","api","blog","dev","staging","test",
         "portal","dashboard","app","shop","cdn","media","static",
         "vpn","secure","beta","auth","login","monitor"]
        if deep else
        ["www","mail","admin","api","dev","staging","test","portal"]
    )
    if len(subs) < max_results:
        def _check(p):
            fd = f"{p}.{base}"
            try: socket.gethostbyname(fd); return fd
            except: return None
        with concurrent.futures.ThreadPoolExecutor(max_workers=30) as ex:
            for r in concurrent.futures.as_completed(
                    {ex.submit(_check,p):p for p in prefixes}, timeout=8):
                res = r.result()
                if res: subs.add(res)
                if len(subs) >= max_results: break

    result = sorted(subs)[:max_results]
    return result or ["No subdomains found"]

# ── CMS detection ─────────────────────────────────────────────────────────────
def detect_cms(url: str, proxies=None, timeout: float = 5) -> str:
    try:
        r = _recon_session.get(url, timeout=timeout, verify=False, proxies=proxies,
                         headers={"User-Agent":"Mozilla/5.0 CyberScan/5.0"})
        html = r.text.lower()
        hdrs = {k.lower():v.lower() for k,v in r.headers.items()}
        for name, sigs in CMS_SIGS.items():
            if any(s in html or s in str(hdrs) for s in sigs):
                return name
        m = re.search(r'<meta name="generator" content="([^"]+)"', r.text, re.I)
        if m:
            gc = m.group(1).lower()
            for name in CMS_SIGS:
                if name.lower() in gc: return name
        return "Unknown / Custom"
    except Exception: return "Detection Failed"

# ── Deep website scan ─────────────────────────────────────────────────────────
def deep_website_scan(url: str, proxies=None) -> Dict:
    results = {"vulnerabilities":[],"security_files":{},"emails":[]}
    try:
        r = requests.get(url, timeout=6, verify=False, proxies=proxies,
                         headers={"User-Agent":"Mozilla/5.0 CyberScan/5.0"})
        html = r.text; headers = r.headers

        # Robots.txt
        try:
            rob = requests.get(url.rstrip("/")+"/robots.txt", timeout=4, verify=False, proxies=proxies)
            if rob.status_code == 200:
                results["security_files"]["robots.txt"] = {"status":"Found","content":rob.text[:300]}
                sensitive = [ln for ln in rob.text.split("\n")
                             if any(k in ln.lower() for k in ("admin","config","backup","private","db"))]
                if sensitive:
                    results["vulnerabilities"].append({
                        "name":"Sensitive Paths in Robots.txt","severity":"LOW",
                        "description":"Sensitive paths found in robots.txt.",
                        "evidence":", ".join(sensitive[:3]),
                        "remediation":"Use access control, not robots.txt."
                    })
        except Exception: pass

        # Security.txt
        try:
            sec = requests.get(url.rstrip("/")+"/well-known/security.txt", timeout=4, verify=False, proxies=proxies)
            if sec.status_code != 200:
                results["vulnerabilities"].append({
                    "name":"Missing security.txt","severity":"INFO",
                    "description":"No security.txt found.",
                    "remediation":"Add /.well-known/security.txt (RFC 9116)."
                })
        except Exception: pass

        # Email exposure
        emails = list(set(re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', html)))
        if emails:
            results["emails"] = emails[:10]
            results["vulnerabilities"].append({
                "name":"Email Exposure","severity":"LOW",
                "description":f"{len(emails)} email(s) exposed in source.",
                "evidence":", ".join(emails[:3]),
                "remediation":"Use contact forms or mailto obfuscation."
            })

        # Missing security headers
        checks = [
            ("X-Content-Type-Options","Missing X-Content-Type-Options","LOW","MIME sniffing risk."),
            ("Strict-Transport-Security","Missing HSTS","MEDIUM","SSL stripping risk."),
            ("Content-Security-Policy","Missing CSP","MEDIUM","XSS amplification risk."),
            ("X-Frame-Options","Missing X-Frame-Options","LOW","Clickjacking risk."),
            ("Referrer-Policy","Missing Referrer-Policy","LOW","Referrer leakage risk."),
        ]
        for hdr, name, sev, desc in checks:
            if hdr not in headers:
                results["vulnerabilities"].append({
                    "name":name,"severity":sev,"description":desc,
                    "evidence":f"{hdr} header absent",
                    "remediation":f"Add {hdr} to all responses."
                })
    except Exception as e:
        logger.error(f"deep_website_scan error: {e}")
    return results

# ── Light scan parallel runner ────────────────────────────────────────────────
def run_light_recon(url: str, hostname: str, proxies=None) -> dict:
    """
    Ultra-fast parallel burst: 8 tasks, aggressive timeouts.
    Target total: <8s wall time.
    """
    results = {}
    tasks = {
        "ip":        (check_ip,        hostname),
        "dns":       (check_dns,       hostname),
        "http":      (check_http_info, url, proxies, 4),
        "ssl":       (check_ssl,       hostname, 4),
        "ports":     (check_ports,     hostname, 0.4),
        "cms":       (detect_cms,      url, proxies, 4),
    }
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        fmap = {ex.submit(fn, *args): name for name, (fn, *args) in tasks.items()}
        for f in concurrent.futures.as_completed(fmap, timeout=10):
            name = fmap[f]
            try: results[name] = f.result()
            except Exception: results[name] = None
    return results

# ── Deep scan parallel runner ─────────────────────────────────────────────────
def run_deep_recon(url: str, hostname: str, proxies=None) -> dict:
    """
    Full parallel sweep: all recon tasks + subdomain enum + deep scan.
    Target: <60s wall time.
    """
    results = {}
    tasks = {
        "ip":         (check_ip,           hostname),
        "dns":        (check_dns,          hostname),
        "http":       (check_http_info,    url, proxies, 7),
        "ssl":        (check_ssl,          hostname, 6),
        "ports":      (check_ports,        hostname, 0.7),
        "subdomains": (enumerate_subdomains, hostname, proxies, 25, True),
        "cms":        (detect_cms,         url, proxies, 6),
        "deep_scan":  (deep_website_scan,  url, proxies),
    }
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        fmap = {ex.submit(fn, *args): name for name, (fn, *args) in tasks.items()}
        for f in concurrent.futures.as_completed(fmap, timeout=50):
            name = fmap[f]
            try: results[name] = f.result()
            except Exception: results[name] = None
    return results

# ── Backwards-compat alias ────────────────────────────────────────────────────
def run_recon(url: str, proxies=None) -> dict:
    hostname = urlparse(url).hostname
    r = run_light_recon(url, hostname, proxies)
    out = {"url": url, "hostname": hostname,
           "ip": r.get("ip","Unknown"), "dns_records": r.get("dns",""),
           "tls": (r.get("ssl") or {}).get("tls",""), "ssl_issuer": (r.get("ssl") or {}).get("issuer",""),
           "ports": r.get("ports",[]), "subdomains": ["No subdomains found"],
           "technology": r.get("cms","Unknown")}
    out.update(r.get("http") or {})
    return out
