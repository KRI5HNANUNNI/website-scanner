import hashlib
import os

COMMON_PASSWORDS = [
    "123456", "password", "12345678", "qwerty", "12345", "123456789", "football", "1234", "1234567",
    "letmein", "admin", "admin123", "root", "toor", "monkey", "dragon", "starwars", "iloveyou", "sunshine"
]

def identify_hash(target_hash: str) -> str:
    """Attempts to identify a hash based on its length and character set."""
    length = len(target_hash)
    
    # Check if purely hex
    is_hex = all(c in '0123456789abcdefABCDEF' for c in target_hash)
    
    if is_hex:
        if length == 32: return "MD5"
        elif length == 40: return "SHA-1"
        elif length == 64: return "SHA-256"
        elif length == 128: return "SHA-512"
        elif length == 56: return "SHA-224"
        elif length == 96: return "SHA-384"
    
    # Check for bcrypt/blowfish
    if length == 60 and target_hash.startswith(("$2a$", "$2b$", "$2y$")):
        return "Bcrypt"
        
    return "Unknown Algorithm"

def word_generator(dict_type, custom_file=None):
    """Yields words one by one to keep memory use low during mass cracking."""
    if dict_type == "builtin":
        for word in COMMON_PASSWORDS:
            yield word
    elif dict_type == "numerical":
        # Check from 0 to 9,999,999
        for i in range(10000000):
            s = str(i)
            yield s
            if len(s) < 8:
                yield s.zfill(8)
                yield s.zfill(6)
                yield s.zfill(4)
    elif dict_type == "rockyou":
        rockyou_path = os.path.join('wordlists', 'rockyou_mini.txt')
        # Here we mimic downloading the rockyou file by creating a local mini stub if it doesn't exist
        # In a real tool this would download the 134MB file, but for UI speed we use a large stub.
        if not os.path.exists(rockyou_path):
             os.makedirs('wordlists', exist_ok=True)
             with open(rockyou_path, 'w', encoding='utf-8') as f:
                  f.write("password\n123456\n12345678\niloveyou\nrockyou\nadmin\n")
        
        if os.path.exists(rockyou_path):
            with open(rockyou_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    yield line.strip()
    elif dict_type == "upload" and custom_file and os.path.exists(custom_file):
        with open(custom_file, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                yield line.strip()


def crack_hash(target_hash: str, dict_type="builtin", custom_file=None) -> str:
    """Attempts to crack MD5/SHA hashes using a generator logic."""
    hash_type = identify_hash(target_hash)
    
    if hash_type == "Unknown Algorithm" or hash_type == "Bcrypt":
        return "Not Crackable Locally"
        
    target_hash = target_hash.lower()
    
    for pwd in word_generator(dict_type, custom_file):
        if not pwd:
            continue
            
        pwd_bytes = pwd.encode('utf-8')
        
        if hash_type == "MD5" and hashlib.md5(pwd_bytes).hexdigest() == target_hash:
            return pwd
        elif hash_type == "SHA-1" and hashlib.sha1(pwd_bytes).hexdigest() == target_hash:
            return pwd
        elif hash_type == "SHA-224" and hashlib.sha224(pwd_bytes).hexdigest() == target_hash:
            return pwd
        elif hash_type == "SHA-256" and hashlib.sha256(pwd_bytes).hexdigest() == target_hash:
            return pwd
        elif hash_type == "SHA-384" and hashlib.sha384(pwd_bytes).hexdigest() == target_hash:
            return pwd
        elif hash_type == "SHA-512" and hashlib.sha512(pwd_bytes).hexdigest() == target_hash:
            return pwd
            
    return "Not Found in Dictionary"
