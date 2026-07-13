import requests
import concurrent.futures

import urllib3 # type: ignore
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Minimal, highly-effective wordlist to ensure speed constraint is met
FAST_DIR_LIST = [
    "admin", "login", "setup", "config", "backup", "db", "sql", "api",
    "wp-admin", "wp-login.php", "phpmyadmin", ".env", ".git/config", "test",
    "dashboard", "manager", "server-status", "old", "dev", "staging",
    "robots.txt", "sitemap.xml", "assets", "uploads", "images"
]

def _check_fuzz_path(base_url, path, proxies=None):
    """Internal helper to check a single directory path."""
    target = f"{base_url}{path}"
    try:
        r = requests.get(target, timeout=3, verify=False, allow_redirects=False, proxies=proxies)
        if r.status_code in [200, 403]:
            return f"/{path} (HTTP {r.status_code})"
    except:
        pass
    return None

def fast_dir_fuzz(base_url, proxies=None):
    """
    Rapidly tests common hidden paths using HEAD/GET requests.
    Returns a list of URLs that returned a 200/403.
    """
    found_paths = []
    
    # Ensure trailing slash for joining
    if not base_url.endswith("/"):
        base_url += "/"

    # Use a large thread pool since these are tiny, non-blocking requests
    with concurrent.futures.ThreadPoolExecutor(max_workers=15) as executor:
        futures = [executor.submit(_check_fuzz_path, base_url, p, proxies) for p in FAST_DIR_LIST]
        
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                found_paths.append(res)
                
    if not found_paths:
        return ["No common hidden paths found."]
        
    return sorted(found_paths)

    return sorted(found_paths)

def advanced_dir_fuzz(base_url, wordlist_type="common", max_threads=50, proxies=None):
    """
    Advanced brute forcer that uses larger wordlists based on user selection.
    """
    wordlists = {
        "common": FAST_DIR_LIST,
        "big": FAST_DIR_LIST + [
            "administrator", "cpanel", "webmail", "logs", "nginx_status", "env", "git", "svn", "idea", "vscode", 
            "passwd", "shadow", "config.php", "config.inc", "db.sql", "dump.sql", "backup.zip", "data", "test.html", 
            "info.php", "phpinfo.php", "secret", "credentials", "id_rsa", "id_dsa", ".ssh", ".bash_history", 
            ".mysql_history", "wp-config.php.bak", "config.php.old", "database.yml", "settings.py", "web.config",
            "db_backup.sql", "mysql.sql", "backup.tar.gz", "archive.zip", "temp", "tmp", "hidden", ".env.local",
            ".env.prod", ".env.dev", "docker-compose.yml", "Dockerfile", "package.json", "composer.json"
        ],
        "api": [
            "api/v1", "api/v2", "api/v3", "api/users", "api/admin", "graphql", "swagger", "swagger-ui", "docs", 
            "api-docs", "v1", "v2", "rest", "soap", "rpc", "xmlrpc.php", "wp-json", "api/auth", "api/status", 
            "api/config", "api/debug", "api/test", "api/v1/user", "api/v1/admin", "api/health", "api/metrics",
            "api/version", "api/explorer", "graphiql", "playground", "api/v1/auth/login"
        ]
    }
    
    target_list = wordlists.get(wordlist_type, FAST_DIR_LIST)
    found_paths = []
    
    if not base_url.endswith("/"):
        base_url += "/"

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = [executor.submit(_check_fuzz_path, base_url, p, proxies) for p in target_list]
        
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                found_paths.append(res)
                
    return sorted(found_paths)

if __name__ == "__main__":
    res = fast_dir_fuzz("http://testphp.vulnweb.com")
    print(res)
