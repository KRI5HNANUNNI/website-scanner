import hashlib
import os
import math

# --- Signature Database ---
SIGNATURES = {
    "Webshell/PHP": [
        b"eval(base64_decode", 
        b"shell_exec", 
        b"system(", 
        b"passthru", 
        b"gzinflate(base64_decode",
        b"assert(base64_decode",
        b"exec(base64_decode"
    ],
    "Malware/Powershell": [
        b"powershell.exe -nop -w hidden", 
        b"IEX (New-Object Net.WebClient)", 
        b"-EncodedCommand",
        b"System.Reflection.AssemblyName",
        b"FromBase64String"
    ],
    "Malware/Script": [
        b"WScript.Shell",
        b"document.write(unescape",
        b"fromCharCode",
        b"eval(function(p,a,c,k,e,d)"
    ],
    "Trojan/Indicators": [
        b"CreateRemoteThread", 
        b"WriteProcessMemory", 
        b"GetProcAddress", 
        b"LoadLibraryA",
        b"VirtualAllocEx"
    ],
    "Ransomware/Alerts": [
        b".encrypted", 
        b"YOUR_FILES_ARE_ENCRYPTED", 
        b"DECRYPT_INSTRUCTIONS",
        b"all your files have been encrypted"
    ]
}

def calculate_entropy(data):
    """
    Calculates the Shannon entropy of a byte string.
    High entropy (> 7.5) often indicates compressed or encrypted data (malware packing).
    """
    if not data:
        return 0
    entropy = 0
    for x in range(256):
        p_x = float(data.count(x)) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log(p_x, 2)
    return entropy

def scan_file_bytes(filename, content):
    """
    Analyzes file bytes for malicious patterns, suspicious entropy, and dangerous extensions.
    """
    file_size = len(content)
    sha256 = hashlib.sha256(content).hexdigest()
    
    findings = []
    
    # 1. Signature Matching (Heuristics)
    for category, sigs in SIGNATURES.items():
        for sig in sigs:
            if sig in content:
                findings.append(f"Matched {category} pattern: {sig.decode(errors='ignore')[:30]}...")
    
    # 2. Entropy Check
    entropy = calculate_entropy(content)
    if entropy > 7.6:
        findings.append(f"Suspiciously high entropy ({entropy:.2f}) - Highly likely packed or encrypted.")
    
    # 3. Extension-based Risks
    suspicious_exts = ['.exe', '.dll', '.scr', '.vbs', '.js', '.sh', '.py', '.php', '.jsp', '.asp', '.aspx', '.msi', '.bat', '.ps1']
    _, ext = os.path.splitext(filename)
    if ext.lower() in suspicious_exts:
        findings.append(f"Potentially executable/script extension detected: {ext}")
        
    # 4. Binary Headers for scripts
    if ext.lower() in ['.php', '.txt', '.js'] and b"\x7fELF" in content[:4]:
         findings.append("Suspicious: ELF binary header found in text-based extension.")
    if ext.lower() in ['.php', '.txt', '.js'] and b"MZ" in content[:2]:
         findings.append("Suspicious: Windows Executable (MZ) header found in text-based extension.")

    # Risk Classification
    risk_level = "CLEAN"
    score = len(findings)
    
    # Specific Critical Triggers
    critical_triggers = [b"eval(base64_decode", b"shell_exec", b"powershell.exe", b"VirtualAllocEx"]
    if any(t in content for t in critical_triggers):
        score += 2

    if score >= 3:
        risk_level = "HIGH"
    elif score >= 1:
        risk_level = "MEDIUM"
    
    return {
        "filename": filename,
        "size": file_size,
        "hash": sha256,
        "findings": findings,
        "risk_level": risk_level,
        "entropy": round(entropy, 2)
    }
