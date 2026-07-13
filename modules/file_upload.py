import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin
import os

def test_file_upload(url: str, proxies: "dict | None" = None) -> dict:
    """
    Scans a given URL for file upload forms and attempts a basic bypass test.
    Returns details if a potentially vulnerable upload form is found.
    """
    result = {
        "vulnerable": False,
        "form_found": False,
        "details": "No upload form detected."
    }
    
    try:
        response = requests.get(url, timeout=5, verify=False, proxies=proxies)
        soup = BeautifulSoup(response.text, 'html.parser')
        
        # Heuristic to find a file upload form
        forms = soup.find_all('form')
        upload_form = None
        file_input_name = None
        
        for form in forms:
            inputs = form.find_all('input')
            for inp in inputs:
                if inp.get('type') == 'file':
                    upload_form = form
                    file_input_name = inp.get('name', 'file')
                    break
            if upload_form:
                break
                
        if upload_form is None:
            return result
            
        result["form_found"] = True
        
        action = upload_form.get('action') if upload_form else None
        method_raw = upload_form.get('method') if upload_form else None
        method = str(method_raw).lower() if method_raw else 'post'
        target_url = urljoin(url, action) if action else url
        
        base_data = {}
        inputs = upload_form.find_all('input') if upload_form else []
        for inp in inputs:
            name = inp.get('name')
            if name and name != file_input_name and inp.get('type') not in ['file', 'submit']:
                base_data[name] = inp.get('value', 'test')

        # Test #1: Try to upload a harmless PHP shell disguise
        # We don't want to actually upload a shell for safety, just test the validation
        files = {
            file_input_name: ("test_payload_1337.php", "<?php echo 'VULNERABLE'; ?>", "application/x-php")
        }
        
        try:
            if method == 'post':
                upload_resp = requests.post(target_url, data=base_data, files=files, timeout=5, verify=False, proxies=proxies)
            else:
                upload_resp = requests.get(target_url, params=base_data, timeout=5, verify=False, proxies=proxies) # Some weird forms might GET, but files need POST. Default to POST for files.
                upload_resp = requests.post(target_url, data=base_data, files=files, timeout=5, verify=False, proxies=proxies)

            html = upload_resp.text.lower()
            
            # Heuristics for a successful bypass:
            # - No stereotypical error messages (e.g. "invalid file type", "only images allowed")
            # - Presence of "success", "uploaded", or the file name in the response
            error_keywords = ["invalid", "error", "not allowed", "failed", "type not supported", "must be an image"]
            success_keywords = ["success", "uploaded", "test_payload_1337.php"]
            
            has_error = any(ek in html for ek in error_keywords)
            has_success = any(sk in html for sk in success_keywords)
            
            if has_success and not has_error:
                result["vulnerable"] = True
                result["details"] = f"Potentially vulnerable upload at {target_url}. Accepted .php extension."
            else:
                result["details"] = f"Upload form found at {target_url}, but payload was rejected or unconfirmed."
                
        except Exception as e:
            result["details"] = f"Upload form found but test failed: {str(e)[:50]}"
            
    except Exception as e:
        pass
        
    return result

if __name__ == "__main__":
    print(test_file_upload("http://testphp.vulnweb.com/"))
