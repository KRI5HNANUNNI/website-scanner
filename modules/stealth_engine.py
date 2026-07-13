import threading
import time
import random
import requests
import functools
from flask import request, g
from urllib.parse import urlparse

# Global state for the 429 Kill Switch
_stealth_pause_event = threading.Event()
_stealth_pause_event.set() # Set means "go", clear means "pause"

def _is_stealth_enabled():
    """Helper to safely check if stealth mode is active in the current context."""
    try:
        return getattr(g, 'stealth_mode', False)
    except RuntimeError:
        # We are outside of a Flask request context (e.g., background thread).
        # We'll need a different mechanism for threads if we want thread-local strictness,
        # but for now, we assume if the parent request set it, the thread might inherit it 
        # *only* if the context was pushed, which is not usually the case in vanilla ThreadPoolExecutor.
        # So we patch the ThreadPoolExecutor in app.py to copy context, or we rely on 
        # a global config for background tasks.
        return False

def _get_stealth_target():
    try:
        return getattr(g, 'stealth_target_domain', None)
    except RuntimeError:
        return None

def patch_requests():
    """
    Monkey-patches requests.Session.request to automatically apply:
    1. Jitter
    2. Scope Locks
    3. Custom Headers
    4. 429 Kill Switch Handling
    """
    original_session_request = requests.Session.request

    @functools.wraps(original_session_request)
    def stealth_request_wrapper(session, method, url, **kwargs):
        # 0. Check stealth mode (Fallback to custom thread-local logic if needed)
        is_stealth = False
        target_domain = None
        try:
            is_stealth = getattr(g, 'stealth_mode', False)
            target_domain = getattr(g, 'stealth_target_domain', None)
        except RuntimeError:
            # We are in a background thread. Thread context propagation is tricky.
            # Instead, we will rely on a thread-local storage set by the executor monkeypatch.
            pass
            
        if hasattr(threading.current_thread(), "stealth_mode"):
            is_stealth = threading.current_thread().stealth_mode
            target_domain = threading.current_thread().stealth_target_domain

        if not is_stealth:
            return original_session_request(session, method, url, **kwargs)

        # Wait if the global kill switch threw a pause (Event is cleared)
        _stealth_pause_event.wait()

        # 1. Jitter (Delay)
        time.sleep(random.uniform(1.5, 3.5))

        # 2. Strict Scope Constraint
        if target_domain:
            out_parsed = urlparse(url)
            out_domain = out_parsed.netloc.split(':')[0]
            # Ensure the out_domain ends with the target_domain (subdomains allowed)
            # Or exact match
            if not out_domain.endswith(target_domain):
                # Dropped by Scope Guard
                dummy_resp = requests.Response()
                dummy_resp.status_code = 403
                dummy_resp._content = b"Blocked by Bug Bounty Stealth Scope Guard"
                dummy_resp.url = url
                return dummy_resp

        # 3. Header Injection
        headers = kwargs.get('headers', {})
        # requests sometimes uses internal structures, but dictionary works in kwargs usually
        headers['User-Agent'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) CustomScanner/1.0 (BugBounty-Testing)'
        headers['X-Bug-Bounty'] = 'Authorized-VDP-Testing'
        kwargs['headers'] = headers

        # 4. Execute with 429 Handling
        try:
            resp = original_session_request(session, method, url, **kwargs)
            
            # WAF Block or 429 Logic
            if resp.status_code == 429 or (resp.status_code == 403 and "cloudflare" in resp.text.lower()):
                # We hit a rate limit. Trigger global kill switch!
                _stealth_pause_event.clear()
                print("[STEALTH ENGINE] 429/WAF Detected! Suspending all threads for 60 seconds...")
                
                # We spawn a monitor thread to unlock the system later
                def release_pause():
                    time.sleep(60)
                    print("[STEALTH ENGINE] Wait over. Resuming threads with exponential backoff potential.")
                    _stealth_pause_event.set()
                    
                threading.Thread(target=release_pause, daemon=True).start()
                
                # Recursively wait and retry once.
                _stealth_pause_event.wait()
                time.sleep(random.uniform(2.0, 5.0)) # Extra backoff after unlocking
                return original_session_request(session, method, url, **kwargs)

            return resp
            
        except Exception as e:
            raise e

    requests.Session.request = stealth_request_wrapper
    print("[STEALTH ENGINE] Python requests library heavily patched.")

def stealth_mode_enforcer(route_function):
    """
    Decorator for intercepting incoming HTTP scanner routes.
    """
    @functools.wraps(route_function)
    def wrapper(*args, **kwargs):
        # Extract stealth_mode flag
        stealth = request.args.get('stealth_mode') == 'true' or request.form.get('stealth_mode') == 'true'
        
        # Only parse JSON if the content type is application/json
        if not stealth and request.is_json:
             try:
                 data = request.get_json()
                 stealth = data.get('stealth_mode') is True or str(data.get('stealth_mode', '')).lower() == 'true'
             except:
                 pass
        
        g.stealth_mode = stealth
        if stealth:
            print("[STEALTH ENGINE] Inbound Scan Request Activated with Stealth Mode.")
            # Extract target url
            url = request.args.get('url') or request.form.get('url')
            if request.is_json:
                 try:
                     url = url or request.get_json().get('url')
                 except:
                     pass
            if url:
                if not url.startswith('http'):
                    url = 'http://' + url
                g.stealth_target_domain = urlparse(url).netloc.split(':')[0]
            else:
                g.stealth_target_domain = None
                
        return route_function(*args, **kwargs)
    return wrapper
