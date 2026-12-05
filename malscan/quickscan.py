"""Quick Scan: check the places malware uses to start itself automatically.

On macOS that is mainly LaunchAgents and LaunchDaemons: small .plist files
that tell the system to run a program at login or startup. A Quick Scan reads
each of those, checks the plist itself for warning signs, and also scans the
program it launches. Shell start-up files (~/.zshrc etc.) are included too,
because malware sometimes adds a line there.
"""

import os
import plistlib
import sys
from typing import Dict, List, Optional, Tuple

HOME = os.path.expanduser("~")

MAC_LAUNCH_DIRS = [
    os.path.join(HOME, "Library", "LaunchAgents"),
    "/Library/LaunchAgents",
    "/Library/LaunchDaemons",
    "/Library/StartupItems",
]
LINUX_AUTOSTART_DIRS = [
    os.path.join(HOME, ".config", "autostart"),
    os.path.join(HOME, ".config", "systemd", "user"),
    "/etc/systemd/system",
    "/etc/cron.d",
    "/etc/xdg/autostart",
]
SHELL_STARTUP_FILES = [".zshrc", ".zprofile", ".zshenv", ".zlogin", ".bashrc", ".bash_profile",
                       ".profile", ".bash_login"]

HIDDEN_PLACES = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/Users/Shared/", "/dev/shm/")
INTERPRETERS = {"sh", "bash", "zsh", "dash", "python", "python2", "python3", "perl", "ruby", "osascript", "node"}


def startup_locations() -> List[str]:
    """Existing folders and files a Quick Scan should look at on this computer."""
    dirs = MAC_LAUNCH_DIRS if sys.platform == "darwin" else LINUX_AUTOSTART_DIRS
    found = [d for d in dirs if os.path.isdir(d)]
    found += [os.path.join(HOME, f) for f in SHELL_STARTUP_FILES if os.path.isfile(os.path.join(HOME, f))]
    return found


def read_launch_plist(data: bytes) -> Optional[Dict]:
    """Parse a launchd plist (XML or binary). Returns None if it isn't one."""
    try:
        plist = plistlib.loads(data)
    except Exception:
        return None
    if not isinstance(plist, dict) or not ("Program" in plist or "ProgramArguments" in plist):
        return None
    return plist


def launch_command(plist: Dict) -> Tuple[str, List[str]]:
    """The program a launch item runs, and its full argument list."""
    args = plist.get("ProgramArguments") or []
    args = [str(a) for a in args] if isinstance(args, list) else []
    program = str(plist.get("Program") or (args[0] if args else ""))
    return program, args


def _is_hidden(path: str) -> bool:
    if path.startswith(HIDDEN_PLACES):
        return True
    return any(part.startswith(".") and part not in (".", "..") for part in path.split("/")[:-1]) or \
        os.path.basename(path).startswith(".")


def launch_findings(path: str, data: bytes) -> List[Tuple[str, str, int]]:
    """Warning signs in a LaunchAgent/LaunchDaemon plist, as (rule_id, description, score)."""
    plist = read_launch_plist(data)
    if plist is None:
        return []
    findings = []
    program, args = launch_command(plist)
    label = str(plist.get("Label", ""))
    persistent = bool(plist.get("RunAtLoad") or plist.get("KeepAlive"))

    if program.startswith(HIDDEN_PLACES):
        findings.append(("launch_temp_program",
                         "Starts a program from a temporary or shared folder ({})".format(program), 50))
    elif program and _is_hidden(program):
        findings.append(("launch_hidden_program",
                         "Starts a program from a hidden folder ({})".format(program), 30))

    name = os.path.basename(program).lower()
    if name in INTERPRETERS and any(a in ("-c", "-e") for a in args[1:]):
        findings.append(("launch_inline_script",
                         "Runs inline {} code at {}".format(name, "every login/startup" if persistent else "launch"), 40))
        joined = " ".join(args).lower()
        if any(x in joined for x in ("curl ", "wget ", "base64", "/dev/tcp/", "nc ")):
            findings.append(("launch_inline_network",
                             "Inline start-up code downloads, decodes or opens a network connection", 35))

    if program and program.startswith("/") and not os.path.exists(program) and persistent:
        findings.append(("launch_missing_program",
                         "Starts a program that no longer exists ({}) - leftover or removed malware".format(program), 10))

    # Apple's own items live in /System; a third-party item pretending to be Apple's is a red flag.
    if label.lower().startswith("com.apple.") and "/Library/" in path and not program.startswith(("/System/", "/usr/")):
        findings.append(("launch_fake_apple",
                         "Calls itself an Apple item ({}) but runs {}".format(label, program or "an unknown program"), 45))
    return findings


def launch_programs(locations: List[str]) -> List[str]:
    """Programs referenced by the launch items in these folders, so they get scanned too."""
    programs = []
    for loc in locations:
        if not os.path.isdir(loc):
            continue
        for name in sorted(os.listdir(loc)):
            if not name.endswith(".plist"):
                continue
            try:
                with open(os.path.join(loc, name), "rb") as fh:
                    plist = read_launch_plist(fh.read(1024 * 1024))
            except OSError:
                continue
            if not plist:
                continue
            program, args = launch_command(plist)
            candidates = [program]
            # For "python3 /path/script.py" style items, also scan the script.
            if os.path.basename(program).lower() in INTERPRETERS:
                candidates += [a for a in args[1:] if a.startswith("/")]
            for c in candidates:
                if c and os.path.isfile(c) and c not in programs:
                    programs.append(c)
    return programs


def quick_targets() -> List[str]:
    locations = startup_locations()
    return locations + [p for p in launch_programs(locations) if p not in locations]
