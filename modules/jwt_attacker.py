import base64
import json
import hmac
import hashlib

def decode_base64_padded(data: str) -> bytes:
    data = data.replace('-', '+').replace('_', '/')
    padding = len(data) % 4
    if padding:
        data += '=' * (4 - padding)
    return base64.b64decode(data)

def parse_jwt(token: str):
    parts = token.split('.')
    if len(parts) != 3:
        return {"error": "Invalid JWT format"}
        
    try:
        header = json.loads(decode_base64_padded(parts[0]).decode('utf-8'))
        payload = json.loads(decode_base64_padded(parts[1]).decode('utf-8'))
        return {
            "header": header,
            "payload": payload,
            "signature": parts[2],
            "alg": header.get("alg", "Unknown")
        }
    except Exception as e:
         return {"error": str(e)}

def bruteforce_jwt(token: str, wordlist: list):
    parts = token.split('.')
    if len(parts) != 3:
        return None
        
    message = f"{parts[0]}.{parts[1]}".encode('utf-8')
    target_sig = decode_base64_padded(parts[2])
    
    for secret in wordlist:
        sig = hmac.new(secret.encode('utf-8'), message, hashlib.sha256).digest()
        if sig == target_sig:
             return secret
             
    return None
