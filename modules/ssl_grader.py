import ssl
import socket
import datetime

def grade_ssl(hostname: str, port: int = 443) -> dict:
    results = {
        "hostname": hostname,
        "connected": False,
        "tls_version": "Unknown",
        "cipher": "Unknown",
        "cert_valid": False,
        "cert_expiry": "Unknown",
        "grade": "F",
        "warnings": []
    }
    
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                results["connected"] = True
                results["tls_version"] = ssock.version()
                cipher_tuple = ssock.cipher()
                if cipher_tuple:
                     results["cipher"] = cipher_tuple[0]
                     
                cert = ssock.getpeercert()
                if not cert:
                     # Attempt to get unverified cert text
                     cert_bin = ssock.getpeercert(binary_form=True)
                     if cert_bin:
                          results["cert_valid"] = "Unverified/Parsing Failed"
                else:
                    results["cert_valid"] = True
                    # In Python ssl getpeercert() returns a dict, dates are strings
                    exp_date_str = cert.get('notAfter', "Unknown")
                    results["cert_expiry"] = exp_date_str

        # Basic Grading logic
        score = 100
        tls = results["tls_version"]
        
        if tls == "TLSv1.3":
             pass
        elif tls == "TLSv1.2":
             score -= 10
        elif tls in ("TLSv1.1", "TLSv1.0"):
             score -= 50
             results["warnings"].append(f"Deprecated protocol {tls}")
        else:
             score -= 80
             results["warnings"].append("Extremely outdated or missing TLS protocol.")
             
        cipher = results["cipher"]
        if "RC4" in cipher or "DES" in cipher or "MD5" in cipher:
             score -= 40
             results["warnings"].append(f"Weak cipher suite detected: {cipher}")
             
        if not results["cert_valid"]:
             score -= 30
             results["warnings"].append("Certificate could not be validated natively.")
             
        # Assign Grade
        if score >= 90: results["grade"] = "A"
        elif score >= 75: results["grade"] = "B"
        elif score >= 50: results["grade"] = "C"
        else: results["grade"] = "F"
        
    except Exception as e:
         results["warnings"].append(f"Connection failed: {str(e)}")
         
    return results
