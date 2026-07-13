import dns.resolver
from typing import List, Dict

# Signatures for vulnerable CNAMEs
TAKEOVER_SIGNATURES = {
    "github": "github.io",
    "heroku": "herokuapp.com",
    "s3": "s3.amazonaws.com",
    "pantheon": "pantheonsite.io",
    "tumbler": "domains.tumblr.com",
    "wordpress": "wordpress.com"
}

def check_subdomain_takeover(domain: str) -> List[Dict]:
    results = []
    # Very basic subdomain list for demo
    subdomains = ["www", "blog", "dev", "test", "staging", "api", "shop"]
    
    for sub in subdomains:
        target = f"{sub}.{domain}"
        try:
            answers = dns.resolver.resolve(target, 'CNAME')
            for rdata in answers:
                cname_target = str(rdata.target).lower().rstrip('.')
                for service, sig in TAKEOVER_SIGNATURES.items():
                    if sig in cname_target:
                        results.append({
                            "subdomain": target,
                            "cname": cname_target,
                            "service": service,
                            "status": "Vulnerable/Takeover Possible"
                        })
        except Exception:
            pass
            
    return results
