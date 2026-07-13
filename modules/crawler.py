import requests
from requests.adapters import HTTPAdapter
import concurrent.futures
from urllib.parse import urlparse, urljoin, parse_qs
from bs4 import BeautifulSoup # type: ignore
import re
import urllib3 # type: ignore
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_crawler_session = requests.Session()
_crawler_adapter = HTTPAdapter(pool_connections=100, pool_maxsize=100)
_crawler_session.mount('http://', _crawler_adapter)
_crawler_session.mount('https://', _crawler_adapter)


def crawl_and_discover(target_url, max_depth=2, proxies=None):
    """
    Crawls a domain, finding internal links and extracting potential
    parameter injection points across discovered pages.
    """
    visited = set()
    to_visit = [(target_url, 0)]
    
    discovered_endpoints = set()
    discovered_parameters = set()
    endpoint_params = {} # Map URL to list of query parameters
    endpoint_forms = [] # List of form dicts: {url, action, method, inputs}

    base_netloc = urlparse(target_url).netloc
    
    def fetch_page(url_info):
        url, depth = url_info
        if url in visited or depth > max_depth:
            return None
            
        try:
            r = _crawler_session.get(url, timeout=3, verify=False, proxies=proxies)
            if r.status_code == 200:
                return (url, depth, r.text)
        except:
            pass
        return None

    MAX_PAGES = 30  # Increased for deep scan coverage
    while to_visit and len(visited) < MAX_PAGES:
        batch = []
        while to_visit and len(batch) < 20:  # Doubled batch size
            batch.append(to_visit.pop(0))
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=30) as executor:
            futures = [executor.submit(fetch_page, item) for item in batch]
            
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if not result:
                    continue
                    
                current_url: str = result[0]
                current_depth: int = result[1]
                html: str = result[2]
                visited.add(current_url)
                
                # Extract query parameters from the URL itself
                parsed_current = urlparse(current_url)
                url_params = []
                if parsed_current.query:
                    for k in parse_qs(parsed_current.query).keys():
                        discovered_parameters.add(k)
                        url_params.append(k)
                
                if url_params:
                    endpoint_params[current_url] = list(set(url_params))

                soup = BeautifulSoup(html, 'html.parser')
                
                # Find all forms (Parameters for this URL)
                for form in soup.find_all('form'):
                    action = form.get('action')
                    method = form.get('method', 'get').lower()
                    form_url = urljoin(current_url, action) if action else current_url
                    
                    inputs = []
                    for input_tag in form.find_all(['input', 'textarea', 'select']):
                        name = input_tag.get('name')
                        if name:
                            discovered_parameters.add(name)
                            inputs.append(name)
                    
                    if inputs:
                        endpoint_forms.append({
                            "url": current_url,
                            "action": form_url,
                            "method": method,
                            "inputs": list(set(inputs))
                        })
                        
                # Find all links
                for a_tag in soup.find_all('a', href=True):
                    link = a_tag['href']
                    if link.startswith(('javascript:', 'mailto:', 'tel:')):
                        continue
                        
                    full_link = urljoin(current_url, link)
                    parsed_link = urlparse(full_link)
                    
                    if parsed_link.netloc == base_netloc and full_link not in visited:
                        clean_link = full_link.split('#')[0]
                        discovered_endpoints.add(clean_link)
                        to_visit.append((clean_link, current_depth + 1))

    return {
        "crawled_pages": len(visited),
        "endpoints": list(discovered_endpoints)[:20], 
        "parameters": list(discovered_parameters),
        "endpoint_params": endpoint_params,
        "endpoint_forms": endpoint_forms
    }

if __name__ == "__main__":
    # Test execution
    res = crawl_and_discover("http://testphp.vulnweb.com", max_depth=1)
    print(res)
