"""Heuristic detection rules.

Each rule is a bytes regex applied to file content. Scores add up per file:
    score >= MALICIOUS_THRESHOLD  -> malicious
    score >= SUSPICIOUS_THRESHOLD -> suspicious
"""

import re
from typing import List, NamedTuple, Optional, Pattern

MALICIOUS_THRESHOLD = 80
SUSPICIOUS_THRESHOLD = 30


class Rule(NamedTuple):
    id: str
    description: str
    score: int
    pattern: Pattern
    # Restrict to these coarse file kinds (see filetypes.detect); None = any.
    kinds: Optional[tuple] = None


def _r(expr: bytes, flags: int = re.IGNORECASE) -> Pattern:
    return re.compile(expr, flags)


# The EICAR marker is assembled from pieces so this source file is not itself
# flagged by other antivirus products.
_EICAR = b"EICAR-STANDARD-" + b"ANTIVIRUS-TEST-FILE!"

SCRIPT = ("script", "text")

RULES: List[Rule] = [
    Rule("eicar_string", "EICAR anti-malware test string", 100, re.compile(re.escape(_EICAR))),

    # --- Reverse shells / remote code execution --------------------------
    Rule("revshell_devtcp", "Bash reverse shell via /dev/tcp", 70,
         _r(rb"(?:bash|sh)\s+-i\s*[>&]+\s*/dev/tcp/"), SCRIPT),
    Rule("revshell_nc", "Netcat spawning a shell", 60,
         _r(rb"\b(?:nc|ncat|netcat)\b[^\n]{0,60}\s-e\s+/bin/(?:ba)?sh"), SCRIPT),
    Rule("revshell_python", "Python socket reverse shell", 60,
         _r(rb"socket\.socket\([^\n]{0,200}(?:\n[^\n]*){0,6}?os\.dup2\("), SCRIPT),
    Rule("download_pipe_shell", "Downloads and pipes remote content into a shell", 45,
         _r(rb"(?:curl|wget)\s[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"), SCRIPT),

    # --- Obfuscated execution -------------------------------------------
    Rule("php_eval_decode", "PHP eval of decoded/obfuscated payload (webshell)", 70,
         _r(rb"eval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\("), SCRIPT),
    Rule("php_webshell_input", "PHP executes request input (webshell)", 75,
         _r(rb"(?:system|exec|shell_exec|passthru|assert|eval)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)"), SCRIPT),
    Rule("py_exec_b64", "Python exec of base64-decoded code", 55,
         _r(rb"exec\s*\(\s*(?:base64\.b64decode|__import__\(['\"]base64['\"]\))"), SCRIPT),
    Rule("js_eval_atob", "JavaScript eval of decoded payload", 45,
         _r(rb"eval\s*\(\s*(?:atob|unescape|String\.fromCharCode)\s*\("), SCRIPT),
    Rule("powershell_encoded", "PowerShell encoded command", 50,
         _r(rb"powershell(?:\.exe)?[^\n]{0,80}\s-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}")),
    Rule("powershell_download_exec", "PowerShell download-and-execute cradle", 60,
         _r(rb"(?:IEX|Invoke-Expression)[^\n]{0,80}(?:DownloadString|Invoke-WebRequest|iwr\s)")),
    Rule("long_b64_blob", "Very long base64 blob embedded in a script", 15,
         re.compile(rb"[A-Za-z0-9+/]{2000,}={0,2}"), SCRIPT),

    # --- Office macros ----------------------------------------------------
    Rule("vba_autoexec_shell", "Office macro auto-runs and launches a process", 60,
         _r(rb"(?:Auto_?Open|Document_Open|Workbook_Open)[\s\S]{0,4000}?(?:Shell\s*\(|WScript\.Shell|CreateObject\(\s*\"Shell)")),

    # --- Cryptominers ----------------------------------------------------
    Rule("cryptominer", "Cryptocurrency miner indicators", 55,
         _r(rb"stratum\+(?:tcp|ssl)://|\bxmrig\b|\bcryptonight\b|minexmr\.com|nanopool\.org")),

    # --- Persistence -----------------------------------------------------
    Rule("macos_launchagent_hidden", "LaunchAgent/Daemon running a hidden or temp-dir binary", 45,
         _r(rb"<key>ProgramArguments</key>[\s\S]{0,400}?<string>(?:/tmp/|/private/tmp/|/Users/Shared/|[^<]*/\.[^/<]+)")),
    Rule("cron_persistence", "Script installs a cron job that fetches remote content", 40,
         _r(rb"crontab[^\n]{0,200}(?:curl|wget)"), SCRIPT),
    Rule("windows_run_key", "Writes to Windows Run registry key", 35,
         _r(rb"Software\\\\?Microsoft\\\\?Windows\\\\?CurrentVersion\\\\?Run")),

    # --- Credential theft / spying -----------------------------------------
    Rule("keylogger_api", "Keyboard hooking API (possible keylogger)", 30,
         _r(rb"SetWindowsHookEx[AW]?|GetAsyncKeyState|CGEventTapCreate")),
    # Needs a browser name nearby, so ordinary programs that just say
    # "login data" (gpg does) aren't flagged.
    Rule("browser_cred_theft", "Accesses browser credential stores", 35,
         re.compile(rb"(?:Chrome|Chromium|Edge|Brave|Opera|Vivaldi|Firefox|Mozilla)[^\n]{0,200}?"
                    rb"(?:Login Data|logins\.json|key4\.db)|Local State[\s\S]{0,200}encrypted_key")),
    Rule("keychain_dump", "Dumps macOS keychain secrets", 50,
         _r(rb"security\s+(?:dump-keychain|find-generic-password[^\n]{0,80}-w)"), SCRIPT),

    # --- Ransomware / destruction ------------------------------------------
    Rule("ransom_note", "Ransom note language", 45,
         _r(rb"your (?:files|documents)[^\n]{0,40}(?:have been|are) encrypted|pay[^\n]{0,40}bitcoin[^\n]{0,80}decrypt")),
    Rule("shadow_copy_delete", "Deletes Windows shadow copies / backups", 65,
         _r(rb"vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin\s+delete\s+catalog|bcdedit[^\n]{0,40}recoveryenabled\s+no")),
    Rule("rm_rf_root", "Destructive recursive delete of root/home", 50,
         _r(rb"rm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(?:--no-preserve-root\s+)?(?:/\s|/\*|~/?\s|\$HOME/?\s)"), SCRIPT),

    # --- Defense evasion ---------------------------------------------------
    Rule("disable_gatekeeper", "Disables macOS Gatekeeper / quarantine", 40,
         _r(rb"spctl\s+--master-disable|xattr\s+-[a-z]*d[a-z]*\s+com\.apple\.quarantine")),
    Rule("disable_defender", "Disables Windows Defender", 55,
         _r(rb"Set-MpPreference\s+-Disable(?:RealtimeMonitoring|IOAVProtection)\s+\$?true")),
    Rule("history_wipe", "Clears shell history to hide activity", 20,
         _r(rb"history\s+-c|unset\s+HISTFILE|>\s*~/\.(?:bash|zsh)_history"), SCRIPT),
]


# Cheap lowercase substring checks run before each regex: a rule's regex is only
# evaluated if at least one of its literals occurs in the (lowercased) content.
PREFILTERS = {
    "eicar_string": (b"eicar-standard-",),
    "revshell_devtcp": (b"/dev/tcp/",),
    "revshell_nc": (b" -e /bin/",),
    "revshell_python": (b"os.dup2(",),
    "download_pipe_shell": (b"curl", b"wget"),
    "php_eval_decode": (b"eval",),
    "php_webshell_input": (b"$_get", b"$_post", b"$_request", b"$_cookie"),
    "py_exec_b64": (b"exec",),
    "js_eval_atob": (b"eval",),
    "powershell_encoded": (b"powershell",),
    "powershell_download_exec": (b"iex", b"invoke-expression"),
    "vba_autoexec_shell": (b"autoopen", b"auto_open", b"document_open", b"workbook_open"),
    "cryptominer": (b"stratum+", b"xmrig", b"cryptonight", b"minexmr.com", b"nanopool.org"),
    "macos_launchagent_hidden": (b"<key>programarguments</key>",),
    "cron_persistence": (b"crontab",),
    "windows_run_key": (b"currentversion",),
    "keylogger_api": (b"setwindowshookex", b"getasynckeystate", b"cgeventtapcreate"),
    "browser_cred_theft": (b"login data", b"logins.json", b"key4.db", b"encrypted_key"),
    "keychain_dump": (b"dump-keychain", b"find-generic-password"),
    "ransom_note": (b"encrypted", b"bitcoin"),
    "shadow_copy_delete": (b"vssadmin", b"wbadmin", b"bcdedit"),
    "rm_rf_root": (b"rm -",),
    "disable_gatekeeper": (b"spctl", b"com.apple.quarantine"),
    "disable_defender": (b"set-mppreference",),
    "history_wipe": (b"history", b"histfile"),
}
