import requests
import json
import os
import re
import concurrent.futures
from typing import Dict, List, Any

CACHE_FILE = "cve_cache.json"

def get_cve_for_product(product: str, version: str) -> List[str]:
    """Hits the NVD API (with aggressive timeouts) to find up to 3 CVEs for a product version."""
    cache: Dict[str, List[str]] = {}
    if os.path.exists(CACHE_FILE):
        try:
            with open(CACHE_FILE, "r") as f:
                cache = json.load(f)
        except:
            pass
            
    cache_key = f"{product}:{version}"
    if cache_key in cache:
         # To avoid returning lists of dicts from cache mixed with lists of strings
         cached_val = cache[cache_key]
         if cached_val and isinstance(cached_val[0], dict):
             return [c.get("id", "Unknown") for c in cached_val]
         return cached_val
        
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={product}%20{version}&resultsPerPage=3"
    
    try:
        req = requests.get(url, timeout=4)
        if req.status_code == 200:
            data = req.json()
            cves = []
            for item in data.get("vulnerabilities", []):
                cve_id = item.get("cve", {}).get("id")
                if cve_id:
                    cves.append(cve_id)
            
            if not cves:
                cves = ["No recent CVEs dynamically found"]
                
            cache[cache_key] = cves
            with open(CACHE_FILE, "w") as f:
                json.dump(cache, f)
            return cves
            
        elif req.status_code == 403:
             return ["NVD API Rate Limited"]
    except:
        pass
        
    return ["NVD Query Failed (Timeout)"]

def search_cve_by_keyword(keyword: str, proxies=None) -> Dict[str, Any]:
    """Searches NVD for a specific software/keyword, returning structured CVE data."""
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={keyword}&resultsPerPage=10"
    
    results = {
        "keyword": keyword,
        "cves": [],
        "status": "Success"
    }
    
    try:
        # Give it a bit more time for deliberate manual searches
        req = requests.get(url, timeout=10, proxies=proxies)
        
        if req.status_code == 200:
            data = req.json()
            vulns = data.get("vulnerabilities", [])
            
            for item in vulns:
                cve_data = item.get("cve", {})
                cve_id = cve_data.get("id", "Unknown ID")
                
                # Extract description
                desc = "No description available."
                for d in cve_data.get("descriptions", []):
                    if d.get("lang") == "en":
                        desc = d.get("value")
                        break
                        
                # Extract metrics/severity
                severity = "N/A"
                cvss_score = "N/A"
                metrics = cve_data.get("metrics", {})
                
                # Check CVSS v3.1 then v3.0 then v2
                if "cvssMetricV31" in metrics:
                    base = metrics["cvssMetricV31"][0].get("cvssData", {})
                    severity = base.get("baseSeverity", "N/A")
                    cvss_score = str(base.get("baseScore", "N/A"))
                elif "cvssMetricV30" in metrics:
                    base = metrics["cvssMetricV30"][0].get("cvssData", {})
                    severity = base.get("baseSeverity", "N/A")
                    cvss_score = str(base.get("baseScore", "N/A"))
                elif "cvssMetricV2" in metrics:
                    base = metrics["cvssMetricV2"][0].get("cvssData", {})
                    severity = metrics["cvssMetricV2"][0].get("baseSeverity", "N/A")
                    cvss_score = str(base.get("baseScore", "N/A"))
                
                results["cves"].append({
                    "id": cve_id,
                    "description": desc,
                    "severity": severity,
                    "score": cvss_score,
                    "published": cve_data.get("published", "").split("T")[0]
                })
                
            if not results["cves"]:
                results["status"] = "No CVEs Found"
                
        elif req.status_code == 403:
            results["status"] = "NVD API Rate Limited. Try again later."
        else:
            results["status"] = f"API Error: HTTP {req.status_code}"
            
    except requests.exceptions.ProxyError:
        results["status"] = "Proxy Connection Refused. Ensure your SOCKS5/Tor gateway is active."
    except requests.exceptions.ConnectionError:
        results["status"] = "Connection Failed. This may be a proxy issue or NVD is unreachable."
    except requests.exceptions.Timeout:
        results["status"] = "NVD API Timeout. The service is currently slow or the proxy is lagging."
    except Exception as e:
        results["status"] = f"Error: {str(e)}"
        
    return results

def check_cves_for_technologies(cms_info, server, technology, open_ports):
    """
    Parses scanner reconnaissance data to extract versions and queries the NVD in parallel.
    """
    targets = []
    
    # CMS
    if cms_info and cms_info != "Unknown/None Detected":
        # Simplified: if CMS is just "WordPress", we might just check "WordPress" generally, 
        # but realistically NVD needs a version. For now we just query the bare name if no version exists, 
        # but that returns generic results. We'll skip generic CMS queries lacking versions to save time.
        pass

    # Server Header (e.g., Apache/2.4.41)
    if server and server != "Unknown":
        match = re.search(r"([a-zA-Z]+)/([\d\.]+)", server)
        if match:
            targets.append((match.group(1), match.group(2)))

    # Tech Header (e.g., PHP/7.4.3)
    if technology and technology != "Unknown":
        match = re.search(r"([a-zA-Z]+)/([\d\.]+)", technology)
        if match:
            targets.append((match.group(1), match.group(2)))
            
    # Open Ports (Banner Grabbing)
    for port in open_ports:
        # format: "80 (HTTP) [Apache/2.4.41]"
        match = re.search(r"\[([a-zA-Z]+)/([\d\.]+)[^\]]*\]", port)
        if match:
            prod, ver = match.group(1), match.group(2)
            if (prod, ver) not in targets:
                targets.append((prod, ver))

    results: Dict[str, List[str]] = {}
    if not targets:
        return {"Note": "No exact version numbers detected to query NVD."}
        
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
        future_to_target = {
            executor.submit(get_cve_for_product, prod, ver): f"{prod} {ver}" 
            for prod, ver in targets
        }
        for future in concurrent.futures.as_completed(future_to_target):
            target_name = str(future_to_target[future])
            try:
                cves = future.result()
                results[target_name] = cves
            except:
                results[target_name] = ["Error fetching CVEs"]
                
    return results

if __name__ == "__main__":
    print(check_cves_for_technologies("WordPress", "Apache/2.4.49", "PHP/8.1.0", ["80 (HTTP) [nginx/1.18.0]"]))
