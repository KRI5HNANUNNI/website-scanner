import requests
import concurrent.futures
from bs4 import BeautifulSoup
from urllib.parse import urljoin
from typing import List, Dict, Tuple, Any

DEFAULT_CREDS = [
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "123456"),
    ("root", "root"),
    ("root", "password"),
    ("user", "user"),
    ("test", "test"),
    ("guest", "guest")
]

def test_default_credentials(url: str, proxies: dict = None) -> list:
    """
    Scans a given URL for login forms and tests default credentials quickly.
    Returns a list of successful (username, password) tuples if found.
    """
    found_creds = []
    try:
        response = requests.get(url, timeout=5, verify=False, proxies=proxies)
        soup = BeautifulSoup(response.text, 'html.parser')
        
        # Super-fast heuristic to find a login form
        forms = soup.find_all('form')
        login_form = None
        user_field = None
        pass_field = None
        
        for form in forms:
            inputs = form.find_all('input')
            has_password = False
            temp_user = None
            temp_pass = None
            
            for inp in inputs:
                if inp.get('type') == 'password':
                    has_password = True
                    temp_pass = inp.get('name')
                elif inp.get('type') in ['text', 'email'] or 'user' in inp.get('name', '').lower() or 'login' in inp.get('name', '').lower():
                    # Just grab the first likely username field
                    if not temp_user:
                        temp_user = inp.get('name')
            
            if has_password and temp_user and temp_pass:
                login_form = form
                user_field = temp_user
                pass_field = temp_pass
                break
                
        if not login_form or not user_field or not pass_field:
            return [] # No login form detected
            
        if login_form is None:
            return []
            
        action = login_form.get('action')
        method = login_form.get('method', 'get').lower()
        target_url = urljoin(url, action) if action else url
        
        base_data: Dict[str, str] = {}
        for inp in login_form.find_all('input'):
            name = inp.get('name')
            if name and isinstance(name, str) and name not in [user_field, pass_field]:
                base_data[name] = str(inp.get('value', ''))

        # To test authentication success, we need a baseline of a failed login
        baseline_failed_data: Dict[str, str] = dict(base_data)
        if user_field: baseline_failed_data[str(user_field)] = "WRONG_USER_EXPECT_FAIL_123"
        if pass_field: baseline_failed_data[str(pass_field)] = "WRONG_PASS_EXPECT_FAIL_123"
        
        failed_html = ""
        try:
            if method == 'post':
                failed_resp = requests.post(target_url, data=baseline_failed_data, timeout=5, verify=False, proxies=proxies, allow_redirects=True)
            else:
                failed_resp = requests.get(target_url, params=baseline_failed_data, timeout=5, verify=False, proxies=proxies, allow_redirects=True)
            failed_html = failed_resp.text
            failed_len = len(failed_html)
            failed_status = failed_resp.status_code
        except:
            return []

        def check_cred(username: str, password: str) -> "tuple[str, str] | None":
            data: Dict[str, str] = dict(base_data)
            if user_field: data[str(user_field)] = username
            if pass_field: data[str(pass_field)] = password
            
            try:
                if method == 'post':
                    resp = requests.post(target_url, data=data, timeout=5, verify=False, proxies=proxies, allow_redirects=True)
                else:
                    resp = requests.get(target_url, params=data, timeout=5, verify=False, proxies=proxies, allow_redirects=True)
                
                # Heuristics for success:
                # 1. Status code bypass (e.g. 302 instead of 200, or 200 instead of 401)
                # 2. Significant length difference from the failed case
                # 3. Absence of typical failure words if they were present before
                if resp.status_code != failed_status and resp.status_code in [200, 301, 302, 303]:
                    # Significant change in status or redirect
                    if abs(len(resp.text) - failed_len) > 50:
                        return (username, password)
                
                # If length is vastly different, maybe logged in, verify with keywords
                if float(abs(len(resp.text) - failed_len)) / float(max(failed_len, 1)) > 0.15:
                    if "logout" in resp.text.lower() or "sign out" in resp.text.lower() or "dashboard" in resp.text.lower():
                        return (username, password)
                    
            except:
                pass
            return None

        # Multithreaded testing
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
            futures = [executor.submit(check_cred, u, p) for u, p in DEFAULT_CREDS]
            for future in concurrent.futures.as_completed(futures):
                res = future.result()
                if res and res not in found_creds:
                    found_creds.append(res)
                    
        return found_creds
        
    except Exception as e:
        return []

if __name__ == "__main__":
    # Test example
    print(test_default_credentials("http://testphp.vulnweb.com/login.php"))
