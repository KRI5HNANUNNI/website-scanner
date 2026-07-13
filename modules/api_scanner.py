import requests
from urllib.parse import urlparse
import json

def scan_api(target_url: str, proxies=None):
    results = []
    
    # Simple common API route fuzzing
    common_endpoints = ["/api/v1/users", "/api/v2/users", "/api/admin", "/graphql", "/swagger.json", "/openapi.json"]
    
    base_url = target_url.rstrip("/")
    if urlparse(target_url).path.endswith(".json"):
         base_url = target_url.rsplit("/", 1)[0]
    
    for endpoint in common_endpoints:
        test_url = base_url + endpoint
        try:
             res = requests.get(test_url, timeout=5, verify=False, proxies=proxies)
             if res.status_code in [200, 401, 403]:
                 # Check for data exposure
                 is_exposed = False
                 if res.status_code == 200 and "{" in res.text:
                      is_exposed = True
                 results.append({
                     "endpoint": test_url,
                     "status_code": res.status_code,
                     "exposed": is_exposed,
                     "vuln_type": "Data Exposure / BOLA risk" if is_exposed else "Endpoint Discovery"
                 })
        except:
             pass
    
    return results
