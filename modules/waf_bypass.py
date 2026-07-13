import urllib.parse
import binascii

def generate_waf_bypass(payload: str) -> dict:
    """Generates differently encoded versions of a payload to evade WAFs."""
    results = {
        "original": payload
    }
    
    # Standard URL Encode
    results["url_encoded"] = urllib.parse.quote(payload)
    
    # Double URL Encode
    results["double_url_encoded"] = urllib.parse.quote(urllib.parse.quote(payload))
    
    # Hex Encode
    hex_str = ''.join(f"%{binascii.hexlify(c.encode('utf-8')).decode('utf-8')}" for c in payload)
    results["hex_encoded"] = hex_str
    
    # SQLi Specific Evasions (if it looks like SQLi)
    if "SELECT" in payload.upper() or "UNION" in payload.upper():
         results["sqli_case_toggled"] = ''.join([c.lower() if i % 2 == 0 else c.upper() for i, c in enumerate(payload)])
         results["sqli_inline_comments"] = payload.replace(" ", "/**/")
         
    # XSS Specific Evasions (if it looks like XSS)
    if "<script" in payload.lower() or "javascript:" in payload.lower():
         results["xss_mixed_case"] = payload.replace("script", "sCrIpt").replace("onerror", "oNeRrOr")
         results["xss_null_byte"] = payload.replace("<script>", "<\x00script>")

    return results
