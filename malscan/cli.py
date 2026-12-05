"""Command-line interface for malscan."""

import argparse
import json
import os
import sys

from . import __version__, quarantine
from .scanner import DEFAULT_MAX_SIZE, Scanner
from .signatures import SignatureDB, add_user_hash

COLORS = {"malicious": "\033[31m", "suspicious": "\033[33m", "clean": "\033[32m",
          "error": "\033[90m", "skipped": "\033[90m", "bold": "\033[1m", "reset": "\033[0m"}


def _c(name: str, text: str, enabled: bool) -> str:
    return "{}{}{}".format(COLORS[name], text, COLORS["reset"]) if enabled else text


def cmd_scan(args) -> int:
    color = sys.stdout.isatty() and not args.no_color
    sigs = SignatureDB(args.signatures or [])
    scanner = Scanner(sigs, max_size=args.max_size * 1024 * 1024, include_self=args.include_self,
                      follow_symlinks=args.follow_symlinks)

    def progress(i, total, res):
        if args.quiet or args.json == "-":
            return
        if res["verdict"] in ("malicious", "suspicious"):
            sys.stdout.write("\r\033[K" if color else "\n")
            print("{}  {}  (score {})".format(_c(res["verdict"], res["verdict"].upper().ljust(10), color),
                                              res["path"], res["score"]))
            for f in res["findings"]:
                print("      - [{}] {} (+{})".format(f["id"], f["description"], f["score"]))
        elif args.verbose:
            print("{}  {}".format(_c(res["verdict"], res["verdict"].ljust(10), color), res["path"]))
        if color and not args.verbose:
            sys.stdout.write("\r\033[KScanning {}/{} ...".format(i, total))
            sys.stdout.flush()

    report = scanner.scan(args.paths, workers=args.workers, progress=progress)
    if color and not args.quiet and args.json != "-":
        sys.stdout.write("\r\033[K")

    flagged = [r for r in report["results"] if r["verdict"] in ("malicious", "suspicious")]

    if args.quarantine:
        levels = ("malicious", "suspicious") if args.quarantine == "suspicious" else ("malicious",)
        for r in flagged:
            if r["verdict"] in levels:
                try:
                    qid = quarantine.quarantine(r["path"], "; ".join(f["id"] for f in r["findings"]), r["sha256"])
                    r["quarantine_id"] = qid
                    if args.json != "-":
                        print("Quarantined {} -> id {}".format(r["path"], qid))
                except OSError as exc:
                    print("Could not quarantine {}: {}".format(r["path"], exc), file=sys.stderr)

    if args.json:
        out = report if args.all_results else dict(report, results=flagged)
        text = json.dumps(out, indent=2)
        if args.json == "-":
            print(text)
        else:
            with open(args.json, "w", encoding="utf-8") as fh:
                fh.write(text)

    if args.json != "-":
        c = report["counts"]
        print(_c("bold", "\nScan complete", color) + " in {}s - {} files, {} signatures, {} rules".format(
            report["duration_seconds"], report["files_scanned"], report["signatures_loaded"], report["rules_loaded"]))
        print("  {}  {}  {}  errors/skipped: {}".format(
            _c("malicious", "malicious: {}".format(c.get("malicious", 0)), color),
            _c("suspicious", "suspicious: {}".format(c.get("suspicious", 0)), color),
            _c("clean", "clean: {}".format(c.get("clean", 0)), color),
            c.get("error", 0) + c.get("skipped", 0)))
        if args.json:
            print("  Report written to " + os.path.abspath(args.json))

    if report["counts"].get("malicious"):
        return 2
    if report["counts"].get("suspicious"):
        return 1
    return 0


def cmd_quarantine(args) -> int:
    try:
        if args.action == "list":
            items = quarantine.list_items()
            if not items:
                print("Quarantine is empty.")
            for it in items:
                print("{id}  {quarantined_at}  {original_path}\n              reason: {reason}".format(**it))
        elif args.action == "restore":
            print("Restored to " + quarantine.restore(args.id, args.dest or ""))
        elif args.action == "delete":
            quarantine.delete(args.id)
            print("Deleted " + args.id)
    except (KeyError, FileExistsError) as exc:
        print("Error: {}".format(exc), file=sys.stderr)
        return 1
    return 0


def cmd_hash(args) -> int:
    try:
        print("Added to " + add_user_hash(args.digest, args.name))
    except ValueError as exc:
        print("Error: {}".format(exc), file=sys.stderr)
        return 1
    return 0


def cmd_quick(args) -> int:
    from .quickscan import quick_targets
    targets = quick_targets()
    if not targets:
        print("No startup locations found on this computer.")
        return 0
    print("Quick Scan: checking {} startup locations and the programs they launch".format(len(targets)))
    argv = ["scan", *targets, "--max-size", "200"]
    for flag, value in (("--json", args.json), ("--quarantine", args.quarantine)):
        if value:
            argv += [flag, value]
    if args.verbose:
        argv.append("-v")
    if args.no_color:
        argv.append("--no-color")
    return main(argv)


def cmd_ai(args) -> int:
    from . import ai
    try:
        if args.action == "set-key":
            key = args.value or input("Paste your Anthropic API key: ").strip()
            ai.set_key(key)
            print("Saved to " + ai.CONFIG)
            return 0
        if args.action == "remove-key":
            ai.set_key("")
            print("Removed.")
            return 0
        if not args.value:
            print("Error: give a file to explain", file=sys.stderr)
            return 1
        res = Scanner(SignatureDB()).scan_file(os.path.abspath(args.value))
        if res["verdict"] == "error":
            print("Error: " + str(res["error"]), file=sys.stderr)
            return 1
        if args.action == "prompt":
            print(ai.chat_prompt(res))
            return 0
        print("Asking Claude about {} (malscan verdict: {}, score {})...".format(res["path"], res["verdict"], res["score"]))
        a = ai.explain(res)
    except ai.AIError as exc:
        print("Error: {}".format(exc), file=sys.stderr)
        return 1
    print("\nAI verdict: {} ({} confidence)\n\n{}\n".format(a["verdict"].replace("_", " "), a["confidence"], a["summary"]))
    for line in a["what_it_does"]:
        print("  - " + line)
    if a["why_flagged"]:
        print("\nWhy it was flagged: " + a["why_flagged"])
    if a["recommendation"]:
        print("What to do: " + a["recommendation"])
    print("\n(AI analysis can be wrong. Treat it as a second opinion.)")
    return 0


def cmd_gui(args) -> int:
    from .gui import serve
    return serve(port=args.port, open_browser=not args.no_browser, workers=args.workers)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="malscan", description="Lightweight malware scanner")
    p.add_argument("--version", action="version", version="malscan " + __version__)
    sub = p.add_subparsers(dest="command")

    s = sub.add_parser("scan", help="scan files or directories")
    s.add_argument("paths", nargs="+", help="files or directories to scan")
    s.add_argument("--json", metavar="FILE", help="write a JSON report ('-' for stdout)")
    s.add_argument("--all-results", action="store_true", help="include clean files in the JSON report")
    s.add_argument("--quarantine", nargs="?", const="malicious", choices=["malicious", "suspicious"],
                   help="quarantine malicious files (or 'suspicious' to include those too)")
    s.add_argument("--signatures", action="append", metavar="FILE", help="extra hash list file (repeatable)")
    s.add_argument("--max-size", type=int, default=DEFAULT_MAX_SIZE // (1024 * 1024), metavar="MB",
                   help="skip files larger than this (default 100)")
    s.add_argument("--workers", type=int, default=8, help="parallel worker threads (default 8)")
    s.add_argument("--follow-symlinks", action="store_true")
    s.add_argument("--include-self", action="store_true", help="also scan malscan's own source")
    s.add_argument("-v", "--verbose", action="store_true", help="print every file")
    s.add_argument("-q", "--quiet", action="store_true", help="only print the summary")
    s.add_argument("--no-color", action="store_true")
    s.set_defaults(func=cmd_scan)

    q = sub.add_parser("quarantine", help="manage quarantined files")
    q.add_argument("action", choices=["list", "restore", "delete"])
    q.add_argument("id", nargs="?")
    q.add_argument("--dest", help="restore to this path instead of the original")
    q.set_defaults(func=cmd_quarantine)

    k = sub.add_parser("quick", help="Quick Scan: check startup items (LaunchAgents etc.) and what they run")
    k.add_argument("--json", metavar="FILE")
    k.add_argument("--quarantine", nargs="?", const="malicious", choices=["malicious", "suspicious"])
    k.add_argument("-v", "--verbose", action="store_true")
    k.add_argument("--no-color", action="store_true")
    k.set_defaults(func=cmd_quick)

    a = sub.add_parser("ai", help="AI help: 'ai prompt FILE' (text to paste into Claude), 'ai explain FILE' (needs a key)")
    a.add_argument("action", choices=["prompt", "explain", "set-key", "remove-key"])
    a.add_argument("value", nargs="?", help="file to explain, or the key for set-key")
    a.set_defaults(func=cmd_ai)

    g = sub.add_parser("gui", help="open the scanner in your web browser")
    g.add_argument("--port", type=int, default=0, help="port to use (default: any free port)")
    g.add_argument("--no-browser", action="store_true", help="don't open the browser automatically")
    g.add_argument("--workers", type=int, default=4, help="parallel worker threads (default 4)")
    g.set_defaults(func=cmd_gui)

    h = sub.add_parser("hash", help="manage the hash signature list")
    h.add_argument("action", choices=["add"])
    h.add_argument("digest")
    h.add_argument("name", nargs="?", default="Known-Malware")
    h.set_defaults(func=cmd_hash)
    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0
    if args.command == "quarantine" and args.action != "list" and not args.id:
        parser.error("quarantine {} needs an id".format(args.action))
    return args.func(args)
