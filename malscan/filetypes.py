"""File type detection by magic bytes, plus structural heuristics."""

import math
import os
from collections import Counter
from typing import List, Tuple

MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",  # 32-bit
    b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",  # 64-bit
    b"\xca\xfe\xba\xbe",                       # fat/universal (also Java class)
}

EXECUTABLE_EXTS = {".exe", ".dll", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe",
                   ".js", ".jse", ".wsf", ".hta", ".ps1", ".msi", ".jar", ".app", ".command"}
DECOY_EXTS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg",
              ".png", ".gif", ".txt", ".rtf", ".mp3", ".mp4", ".zip"}
SCRIPT_EXTS = {".sh", ".bash", ".zsh", ".py", ".pl", ".rb", ".php", ".js", ".ps1", ".psm1",
               ".vbs", ".bat", ".cmd", ".applescript", ".command", ".hta", ".wsf", ".html", ".htm"}


def detect(head: bytes, path: str) -> str:
    """Return a coarse kind: pe, macho, elf, office_ole, zip, pdf, script, text, binary."""
    if head.startswith(b"MZ"):
        return "pe"
    if head[:4] in MACHO_MAGICS:
        return "macho"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "office_ole"
    if head.startswith(b"PK\x03\x04"):
        return "zip"
    if head.startswith(b"%PDF"):
        return "pdf"
    if head.startswith(b"#!"):
        return "script"
    ext = os.path.splitext(path)[1].lower()
    if ext in SCRIPT_EXTS:
        return "script"
    sample = head[:4096]
    if sample and b"\x00" not in sample:
        return "text"
    return "binary"


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def structural_findings(path: str, kind: str, data: bytes) -> List[Tuple[str, str, int]]:
    """Return (rule_id, description, score) findings that don't come from regex rules."""
    findings = []
    name = os.path.basename(path).lower()
    root, ext = os.path.splitext(name)
    inner_ext = os.path.splitext(root)[1]

    # invoice.pdf.exe style double extensions
    if ext in EXECUTABLE_EXTS and inner_ext in DECOY_EXTS:
        findings.append(("double_extension",
                         "Executable disguised with a double extension ({}{})".format(inner_ext, ext), 60))

    # Executable content hiding behind a document/image extension
    if kind in ("pe", "macho", "elf") and ext in DECOY_EXTS:
        findings.append(("ext_mismatch",
                         "{} executable disguised as {} file".format(kind.upper(), ext), 70))

    # Right-to-left override character used to reverse displayed extension
    if "‮" in os.path.basename(path):
        findings.append(("rtlo_filename", "Filename uses right-to-left override trick", 70))

    # Packed / encrypted executables
    if kind in ("pe", "macho", "elf") and len(data) > 4096:
        ent = shannon_entropy(data)
        if ent > 7.2:
            findings.append(("high_entropy",
                             "Executable has very high entropy ({:.2f}) - likely packed/encrypted".format(ent), 25))
        if kind == "pe" and (b"UPX0" in data[:4096] or b"UPX!" in data[:4096]):
            findings.append(("upx_packed", "PE packed with UPX", 15))

    # Office documents with VBA macros
    if kind == "office_ole" and (b"VBA" in data and b"Attribut" in data):
        findings.append(("office_macro", "Legacy Office document contains VBA macros", 15))
    if kind == "zip" and b"vbaProject.bin" in data:
        findings.append(("office_macro", "Office document contains VBA macros", 15))

    # PDFs that auto-run JavaScript or launch programs
    if kind == "pdf":
        if b"/JavaScript" in data and (b"/OpenAction" in data or b"/AA" in data):
            findings.append(("pdf_autorun_js", "PDF auto-runs embedded JavaScript", 45))
        if b"/Launch" in data:
            findings.append(("pdf_launch", "PDF contains a /Launch action", 50))

    return findings
