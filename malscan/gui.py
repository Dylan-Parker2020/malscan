"""Local web interface for malscan.

    python3 -m malscan gui

Starts a small web server on 127.0.0.1 (this computer only) and opens it in
your browser. The page shows live scan progress, results, and lets you
quarantine, restore and delete files. Every API call needs a random token
that is only in the URL printed at start-up, so other websites can't use it.
"""

import json
import os
import secrets
import subprocess
import sys
import threading
import time
import webbrowser
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from . import __version__, ai, quarantine, quickscan
from .rules import RULES
from .scanner import Scanner
from .signatures import SignatureDB

WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
BATCH = 64


class ScanJob:
    """One scan running in a background thread, with a thread-safe snapshot."""

    def __init__(self, paths: List[str], workers: int = 4, signatures: Optional[SignatureDB] = None,
                 mode: str = "full"):
        self.mode = mode
        self.paths = [os.path.abspath(os.path.expanduser(p)) for p in paths]
        self.workers = workers
        self.sigs = signatures
        self.state = "finding"          # finding -> scanning -> done | cancelled | error
        self.total = 0
        self.done = 0
        self.current = ""
        self.counts: Dict[str, int] = {}
        self.flagged: List[Dict] = []
        self.recent = deque(maxlen=14)
        self.error = ""
        self.started = time.time()
        self.finished: Optional[float] = None
        self.cancel = threading.Event()
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self.run, daemon=True)

    def start(self) -> "ScanJob":
        self.thread.start()
        return self

    def run(self) -> None:
        try:
            scanner = Scanner(self.sigs or SignatureDB())
            files: List[str] = []
            for target in self.paths:
                for path in scanner.iter_files(target):
                    if self.cancel.is_set():
                        break
                    files.append(path)
                    if len(files) % 200 == 0:
                        with self.lock:
                            self.total, self.current = len(files), path
            with self.lock:
                self.total, self.state = len(files), "scanning"
            with ThreadPoolExecutor(max_workers=self.workers) as pool:
                for i in range(0, len(files), BATCH):
                    if self.cancel.is_set():
                        break
                    for res in pool.map(scanner.scan_file, files[i:i + BATCH]):
                        self._record(res)
            with self.lock:
                self.state = "cancelled" if self.cancel.is_set() else "done"
        except Exception as exc:  # shown in the page instead of killing the thread silently
            with self.lock:
                self.state, self.error = "error", str(exc)
        finally:
            with self.lock:
                self.finished = time.time()
                self.current = ""

    def _record(self, res: Dict) -> None:
        verdict = res["verdict"]
        with self.lock:
            self.done += 1
            self.current = res["path"]
            self.counts[verdict] = self.counts.get(verdict, 0) + 1
            self.recent.appendleft({"path": res["path"], "verdict": verdict})
            if verdict in ("malicious", "suspicious"):
                self.flagged.append({k: res[k] for k in ("path", "verdict", "score", "findings", "kind",
                                                          "size", "sha256")})

    def snapshot(self) -> Dict:
        with self.lock:
            end = self.finished or time.time()
            return {
                "state": self.state, "mode": self.mode, "paths": self.paths, "total": self.total, "done": self.done,
                "current": self.current, "counts": dict(self.counts), "error": self.error,
                "elapsed": round(end - self.started, 1), "recent": list(self.recent),
                "flagged": sorted(self.flagged, key=lambda r: -r["score"]),
            }

    def find(self, path: str) -> Optional[Dict]:
        with self.lock:
            return next((r for r in self.flagged if r["path"] == path), None)


def _reveal(path: str) -> None:
    if sys.platform == "darwin":
        subprocess.Popen(["open", "-R", path])
    elif sys.platform.startswith("win"):
        subprocess.Popen(["explorer", "/select,", path])
    else:
        subprocess.Popen(["xdg-open", os.path.dirname(path)])


def _choose_folder() -> str:
    """Native folder picker on macOS; returns '' if cancelled or unsupported."""
    if sys.platform != "darwin":
        return ""
    proc = subprocess.run(["osascript", "-e", 'POSIX path of (choose folder with prompt "Choose a folder to scan")'],
                          capture_output=True, text=True, timeout=600)
    return proc.stdout.strip() if proc.returncode == 0 else ""


class App:
    def __init__(self, workers: int = 4):
        self.token = secrets.token_urlsafe(24)
        self.workers = workers
        self.job: Optional[ScanJob] = None
        self.allowed_hosts = set()

    def info(self) -> Dict:
        home = os.path.expanduser("~")
        quick = [("Downloads", os.path.join(home, "Downloads")), ("Desktop", os.path.join(home, "Desktop")),
                 ("Documents", os.path.join(home, "Documents")), ("Applications", "/Applications"),
                 ("Home folder", home)]
        return {"version": __version__, "rules": len(RULES), "signatures": len(SignatureDB()),
                "platform": sys.platform, "can_browse": sys.platform == "darwin",
                "quick": [{"name": n, "path": p} for n, p in quick if os.path.isdir(p)],
                "quarantined": len(quarantine.list_items()),
                "ai_key": ai.key_source(), "ai_model": ai.MODEL}

    # Each handler returns (status, payload).
    def api(self, method: str, route: str, body: Dict):
        if method == "GET" and route == "info":
            return 200, self.info()
        if method == "GET" and route == "status":
            return 200, self.job.snapshot() if self.job else {"state": "idle"}
        if method == "POST" and route == "scan":
            if self.job and self.job.state in ("finding", "scanning"):
                return 409, {"error": "A scan is already running."}
            if body.get("quick"):
                paths = quickscan.quick_targets()
                if not paths:
                    return 400, {"error": "No startup locations found on this computer."}
                self.job = ScanJob(paths, self.workers, mode="quick").start()
                return 200, {"ok": True}
            paths = [p for p in body.get("paths", []) if isinstance(p, str) and p.strip()]
            if not paths:
                return 400, {"error": "Choose at least one folder or file to scan."}
            missing = [p for p in paths if not os.path.exists(os.path.expanduser(p))]
            if missing:
                return 400, {"error": "Not found: " + ", ".join(missing)}
            self.job = ScanJob(paths, self.workers).start()
            return 200, {"ok": True}
        if method == "POST" and route == "cancel":
            if self.job:
                self.job.cancel.set()
            return 200, {"ok": True}
        if method == "POST" and route == "quarantine-file":
            item = self.job.find(body.get("path", "")) if self.job else None
            if not item:
                return 404, {"error": "That file isn't in the current results."}
            if item.get("quarantine_id"):
                return 200, {"id": item["quarantine_id"]}
            try:
                qid = quarantine.quarantine(item["path"], "; ".join(f["id"] for f in item["findings"]),
                                            item.get("sha256") or "")
            except OSError as exc:
                return 500, {"error": "Could not quarantine: {}".format(exc)}
            item["quarantine_id"] = qid
            return 200, {"id": qid}
        if method == "POST" and route == "reveal":
            path = body.get("path", "")
            if not os.path.exists(path):
                return 404, {"error": "File no longer exists (it may be quarantined)."}
            _reveal(path)
            return 200, {"ok": True}
        if method == "POST" and route == "choose-folder":
            return 200, {"path": _choose_folder()}
        if method == "POST" and route == "explain":
            item = self.job.find(body.get("path", "")) if self.job else None
            if not item:
                return 404, {"error": "That file isn't in the current results."}
            if item.get("ai") and not body.get("again"):
                return 200, item["ai"]
            try:
                item["ai"] = ai.explain(item)
            except ai.AIError as exc:
                return 400, {"error": str(exc)}
            return 200, item["ai"]
        if method == "POST" and route == "ai-prompt":
            item = self.job.find(body.get("path", "")) if self.job else None
            if not item:
                return 404, {"error": "That file isn't in the current results."}
            try:
                return 200, {"prompt": ai.chat_prompt(item)}
            except (ai.AIError, OSError) as exc:
                return 400, {"error": str(exc)}
        if method == "POST" and route == "ai-key":
            try:
                ai.set_key(str(body.get("key", "")))
            except (ai.AIError, OSError) as exc:
                return 400, {"error": str(exc)}
            return 200, {"ai_key": ai.key_source()}
        if method == "GET" and route == "quarantine":
            return 200, {"items": quarantine.list_items()}
        if method == "POST" and route in ("restore", "delete"):
            qid = body.get("id", "")
            try:
                if route == "restore":
                    return 200, {"path": quarantine.restore(qid, body.get("dest") or "")}
                quarantine.delete(qid)
                return 200, {"ok": True}
            except (KeyError, FileExistsError, OSError) as exc:
                return 400, {"error": str(exc).strip("'\"")}
        if method == "GET" and route == "report":
            if not self.job:
                return 404, {"error": "No scan yet."}
            snap = self.job.snapshot()
            snap.pop("recent", None)
            snap["malscan_version"] = __version__
            return 200, snap
        return 404, {"error": "Unknown request."}


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        server_version = "malscan"

        def log_message(self, *args):  # keep the terminal quiet
            pass

        def _send(self, code: int, body: bytes, ctype: str, extra: Optional[Dict] = None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, payload, extra=None):
            self._send(code, json.dumps(payload).encode(), "application/json", extra)

        def _handle(self, method: str):
            # Only answer requests addressed to this computer (blocks DNS-rebinding tricks).
            if self.headers.get("Host", "") not in app.allowed_hosts:
                return self._json(403, {"error": "forbidden"})
            url = urlparse(self.path)
            if method == "GET" and url.path in ("/", "/index.html"):
                with open(os.path.join(WEB_DIR, "index.html"), "rb") as fh:
                    return self._send(200, fh.read(), "text/html; charset=utf-8",
                                      {"Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                                                  "script-src 'self' 'unsafe-inline'; img-src 'self' data:"})
            if not url.path.startswith("/api/"):
                return self._json(404, {"error": "not found"})
            token = self.headers.get("X-Token") or parse_qs(url.query).get("t", [""])[0]
            if not secrets.compare_digest(token, app.token):
                return self._json(403, {"error": "bad token"})
            body = {}
            if method == "POST":
                length = int(self.headers.get("Content-Length") or 0)
                try:
                    body = json.loads(self.rfile.read(length) or b"{}") if length else {}
                except ValueError:
                    return self._json(400, {"error": "bad json"})
            route = url.path[len("/api/"):]
            code, payload = app.api(method, route, body if isinstance(body, dict) else {})
            extra = None
            if route == "report" and code == 200:
                extra = {"Content-Disposition": 'attachment; filename="malscan-report.json"'}
            self._json(code, payload, extra)

        def do_GET(self):
            self._handle("GET")

        def do_POST(self):
            self._handle("POST")

    return Handler


def make_server(port: int = 0, workers: int = 4):
    app = App(workers)
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(app))
    server.daemon_threads = True
    real_port = server.server_address[1]
    app.allowed_hosts = {"127.0.0.1:{}".format(real_port), "localhost:{}".format(real_port)}
    url = "http://127.0.0.1:{}/?t={}".format(real_port, app.token)
    return server, app, url


def serve(port: int = 0, open_browser: bool = True, workers: int = 4) -> int:
    server, _, url = make_server(port, workers)
    print("malscan is running at:\n  {}\n\nKeep this window open while you use it. Press Ctrl+C to stop.".format(url))
    if open_browser:
        threading.Timer(0.4, webbrowser.open, [url]).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0
