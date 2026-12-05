"""Tests for the web interface's server (python3 -m malscan gui)."""

import http.client
import json
import os
import tempfile
import threading
import time
import unittest
from unittest import mock

from malscan import gui, quarantine

J = "".join
EICAR = J([r"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*"]).encode()


class GuiServerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        vault = os.path.join(self.tmp.name, "vault")
        self.patches = [mock.patch.object(quarantine, "VAULT", vault),
                        mock.patch.object(quarantine, "INDEX", os.path.join(vault, "index.json"))]
        for p in self.patches:
            p.start()
        self.scan_dir = os.path.join(self.tmp.name, "files")
        os.makedirs(self.scan_dir)
        for name, data in {"eicar.com": EICAR, "a.txt": b"hello", "b.py": b"print(1)\n"}.items():
            with open(os.path.join(self.scan_dir, name), "wb") as fh:
                fh.write(data)
        self.server, self.app, self.url = gui.make_server(0, workers=2)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def request(self, method, path, body=None, token=True, host=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Host": host or "127.0.0.1:{}".format(self.port)}
        if token:
            headers["X-Token"] = self.app.token
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        try:
            return resp.status, json.loads(raw)
        except ValueError:
            return resp.status, raw

    def wait_done(self):
        for _ in range(100):
            code, s = self.request("GET", "/api/status")
            if s["state"] not in ("finding", "scanning"):
                return s
            time.sleep(0.05)
        self.fail("scan did not finish")

    def test_page_is_served(self):
        code, body = self.request("GET", "/", token=False)
        self.assertEqual(code, 200)
        self.assertIn(b"malscan", body)

    def test_api_needs_token(self):
        self.assertEqual(self.request("GET", "/api/info", token=False)[0], 403)

    def test_rejects_other_hosts(self):
        self.assertEqual(self.request("GET", "/api/info", host="evil.example:80")[0], 403)

    def test_full_scan_and_quarantine_flow(self):
        code, _ = self.request("POST", "/api/scan", {"paths": [self.scan_dir]})
        self.assertEqual(code, 200)
        status = self.wait_done()
        self.assertEqual(status["state"], "done")
        self.assertEqual(status["done"], 3)
        self.assertEqual(status["counts"].get("malicious"), 1)
        bad = status["flagged"][0]["path"]

        code, r = self.request("POST", "/api/quarantine-file", {"path": bad})
        self.assertEqual(code, 200)
        self.assertFalse(os.path.exists(bad))
        code, q = self.request("GET", "/api/quarantine")
        self.assertEqual(len(q["items"]), 1)

        code, r = self.request("POST", "/api/restore", {"id": q["items"][0]["id"]})
        self.assertEqual(code, 200)
        self.assertTrue(os.path.exists(bad))

        code, report = self.request("GET", "/api/report")
        self.assertEqual(code, 200)
        self.assertEqual(report["counts"]["malicious"], 1)

    def test_only_flagged_files_can_be_quarantined(self):
        self.request("POST", "/api/scan", {"paths": [self.scan_dir]})
        self.wait_done()
        code, _ = self.request("POST", "/api/quarantine-file", {"path": os.path.join(self.scan_dir, "a.txt")})
        self.assertEqual(code, 404)
        self.assertTrue(os.path.exists(os.path.join(self.scan_dir, "a.txt")))

    def test_explain_endpoint(self):
        self.request("POST", "/api/scan", {"paths": [self.scan_dir]})
        bad = self.wait_done()["flagged"][0]["path"]
        fake = {"verdict": "likely_malicious", "summary": "test"}
        with mock.patch.object(gui.ai, "explain", return_value=fake) as ex:
            code, r = self.request("POST", "/api/explain", {"path": bad})
            self.assertEqual((code, r), (200, fake))
            ex.assert_called_once()
        code, _ = self.request("POST", "/api/explain", {"path": os.path.join(self.scan_dir, "a.txt")})
        self.assertEqual(code, 404)
        with mock.patch.object(gui.ai, "explain", side_effect=gui.ai.AIError("No key")):
            code, r = self.request("POST", "/api/explain", {"path": bad, "again": True})
            self.assertEqual((code, r["error"]), (400, "No key"))

    def test_copy_for_claude_prompt(self):
        self.request("POST", "/api/scan", {"paths": [self.scan_dir]})
        bad = self.wait_done()["flagged"][0]["path"]
        code, r = self.request("POST", "/api/ai-prompt", {"path": bad})
        self.assertEqual(code, 200)
        self.assertIn("eicar.com", r["prompt"])
        self.assertIn("untrusted", r["prompt"].lower())
        self.assertIn("<file_excerpt>", r["prompt"])

    def test_quick_scan_endpoint(self):
        with mock.patch.object(gui.quickscan, "quick_targets", return_value=[self.scan_dir]):
            code, _ = self.request("POST", "/api/scan", {"quick": True})
        self.assertEqual(code, 200)
        status = self.wait_done()
        self.assertEqual(status["mode"], "quick")
        self.assertEqual(status["done"], 3)

    def test_missing_path_is_reported(self):
        code, r = self.request("POST", "/api/scan", {"paths": ["/no/such/folder"]})
        self.assertEqual(code, 400)
        self.assertIn("Not found", r["error"])


if __name__ == "__main__":
    unittest.main()
