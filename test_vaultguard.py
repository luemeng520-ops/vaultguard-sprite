#!/usr/bin/env python3
"""Offline unit & integration tests for VaultGuard Sprite (mock Sprites Gateway, 0 network)."""

from __future__ import annotations

import base64
import json
import os
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from auditor import audit_repository
from gateway_client import SpriteGitHubGateway, run_zero_secret_canary
from server import make_handler, report_to_markdown
from storage import AuditStore


class MockSpritesGatewayHandler(BaseHTTPRequestHandler):
    """Simulates http://sprite.internal/v1/gateway/github/<conn_id>/... injecting auth outside VM."""

    received_auth_headers: list[str | None] = []

    def log_message(self, fmt: str, *args) -> None:
        pass

    def _json(self, obj, code: int = 200) -> None:
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        self.__class__.received_auth_headers.append(self.headers.get("Authorization"))
        p = self.path.split("?", 1)[0]
        prefix = "/v1/gateway/github/test-conn-123"
        if not p.startswith(prefix):
            self._json({"message": "Not Found"}, 404)
            return
        sub = p[len(prefix):]

        if sub == "/user":
            self._json({"login": "luemeng520-ops", "id": 12345})
        elif sub == "/user/emails":
            # Simulate deny-by-default path restriction!
            self._json({"message": "Blocked by Sprites connector access policy"}, 403)
        elif sub == "/user/repos":
            self._json(
                [
                    {
                        "full_name": "luemeng520-ops/clean-repo",
                        "private": False,
                        "language": "Python",
                        "stargazers_count": 7,
                        "pushed_at": "2026-12-29T10:00:00Z",
                        "description": "Clean test repository",
                    }
                ]
            )
        elif sub == "/repos/luemeng520-ops/clean-repo":
            self._json(
                {
                    "full_name": "luemeng520-ops/clean-repo",
                    "html_url": "https://github.com/luemeng520-ops/clean-repo",
                    "description": "Clean zero-secret agent",
                    "language": "Python",
                    "stargazers_count": 7,
                    "private": False,
                    "default_branch": "main",
                    "archived": False,
                    "pushed_at": "2026-12-29T10:00:00Z",
                    "license": {"spdx_id": "MIT"},
                }
            )
        elif sub == "/repos/luemeng520-ops/clean-repo/contents":
            self._json(
                [
                    {"name": "LICENSE"},
                    {"name": "README.md"},
                    {"name": ".gitignore"},
                    {"name": "SECURITY.md"},
                    {"name": "requirements.txt"},
                    {"name": "test_app.py"},
                ]
            )
        elif sub == "/repos/luemeng520-ops/clean-repo/contents/README.md":
            txt = "# Clean Repo\n" + ("Detailed architecture and security documentation. " * 12)
            self._json({"content": base64.b64encode(txt.encode()).decode()})
        elif sub == "/repos/luemeng520-ops/clean-repo/contents/.gitignore":
            self._json({"content": base64.b64encode(b".env\n*.key\n__pycache__/\n").decode()})
        elif sub == "/repos/luemeng520-ops/clean-repo/contents/requirements.txt":
            self._json({"content": base64.b64encode(b"requests==2.32.3\n").decode()})
        elif sub == "/repos/luemeng520-ops/clean-repo/contents/.github/workflows":
            self._json([], 404)
        elif sub == "/repos/luemeng520-ops/clean-repo/commits":
            self._json(
                [
                    {
                        "sha": "abc1234567890",
                        "author": {"login": "luemeng520-ops"},
                        "commit": {"message": "feat: add zero-secret connector client", "author": {"date": "2026-12-29T09:00:00Z"}},
                    }
                ]
            )
        elif sub == "/repos/luemeng520-ops/clean-repo/commits/abc1234567890":
            self._json({"files": [{"filename": "app.py", "patch": "+print('hello sprites')"}]})
        elif sub == "/repos/luemeng520-ops/clean-repo/issues":
            self._json([])
        elif sub == "/repos/luemeng520-ops/leaky-repo":
            self._json(
                {
                    "full_name": "luemeng520-ops/leaky-repo",
                    "html_url": "https://github.com/luemeng520-ops/leaky-repo",
                    "description": "Unsafe repo",
                    "language": "Python",
                    "stargazers_count": 0,
                    "private": False,
                    "default_branch": "main",
                    "archived": False,
                    "pushed_at": "2026-12-28T00:00:00Z",
                    "license": None,
                }
            )
        elif sub == "/repos/luemeng520-ops/leaky-repo/contents":
            self._json([{"name": ".env"}, {"name": "requirements.txt"}])
        elif sub == "/repos/luemeng520-ops/leaky-repo/contents/requirements.txt":
            self._json({"content": base64.b64encode(b"flask\nrequests\n").decode()})
        elif sub == "/repos/luemeng520-ops/leaky-repo/contents/.github/workflows":
            self._json([{"name": "ci.yml"}])
        elif sub == "/repos/luemeng520-ops/leaky-repo/contents/.github/workflows/ci.yml":
            wf = "on: pull_request_target\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@main\n"
            self._json({"content": base64.b64encode(wf.encode()).decode()})
        elif sub == "/repos/luemeng520-ops/leaky-repo/commits":
            self._json(
                [
                    {
                        "sha": "deadbeef12345",
                        "author": {"login": "dev"},
                        "commit": {"message": "wip", "author": {"date": "2026-12-28T00:00:00Z"}},
                    }
                ]
            )
        elif sub == "/repos/luemeng520-ops/leaky-repo/commits/deadbeef12345":
            fake_tok = "ghp_" + "A" * 36
            self._json({"files": [{"filename": "config.py", "patch": f"+TOKEN='{fake_tok}'"}]})
        elif sub == "/repos/luemeng520-ops/leaky-repo/issues":
            self._json([])
        else:
            self._json({"message": "Not Found"}, 404)


class TestVaultGuardSprite(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mock_srv = HTTPServer(("127.0.0.1", 0), MockSpritesGatewayHandler)
        cls.mock_port = cls.mock_srv.server_address[1]
        cls.mock_thread = threading.Thread(target=cls.mock_srv.serve_forever, daemon=True)
        cls.mock_thread.start()
        cls.gw_base = f"http://127.0.0.1:{cls.mock_port}/v1/gateway/github/test-conn-123"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.mock_srv.shutdown()
        cls.mock_srv.server_close()

    def test_zero_secret_canary_sends_no_auth_and_verifies_policy_block(self) -> None:
        MockSpritesGatewayHandler.received_auth_headers.clear()
        gw = SpriteGitHubGateway(gateway_base=self.gw_base, mode="sprites_gateway", connection_id="test-conn-123")
        with tempfile.TemporaryDirectory() as td:
            # Ensure clean temp dir + no GITHUB_TOKEN in current test env
            saved = {k: os.environ.pop(k) for k in list(os.environ) if "GITHUB_TOKEN" in k.upper() or "GH_TOKEN" in k.upper()}
            try:
                canary = run_zero_secret_canary(gw, scan_roots=[Path(td)])
            finally:
                os.environ.update(saved)
        self.assertTrue(canary["zero_secrets_verified"])
        self.assertEqual(canary["gateway_identity_status"], 200)
        self.assertEqual(canary["gateway_identity_login"], "luemeng520-ops")
        self.assertEqual(canary["policy_probe_status"], 403)
        self.assertIn("ZERO SECRETS", canary["verdict"])
        self.assertTrue(all(h is None for h in MockSpritesGatewayHandler.received_auth_headers))

    def test_audit_clean_repo_scores_100_a_plus(self) -> None:
        gw = SpriteGitHubGateway(gateway_base=self.gw_base, mode="sprites_gateway")
        rep = audit_repository(gw, "luemeng520-ops", "clean-repo")
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["grade"], "A+")
        self.assertEqual(rep["passed_checks"], 12)
        md = report_to_markdown(rep)
        self.assertIn("100/100 (A+)", md)

    def test_audit_leaky_repo_catches_critical_secret_and_workflow_risks(self) -> None:
        gw = SpriteGitHubGateway(gateway_base=self.gw_base, mode="sprites_gateway")
        rep = audit_repository(gw, "luemeng520-ops", "leaky-repo")
        self.assertTrue(rep["ok"])
        self.assertLess(rep["score"], 45)
        by_id = {f["id"]: f for f in rep["findings"]}
        self.assertFalse(by_id["CHK-04"]["passed"])  # .env committed
        self.assertFalse(by_id["CHK-05"]["passed"])  # ghp_ leaked in diff
        self.assertFalse(by_id["CHK-07"]["passed"])  # pull_request_target + @main
        self.assertFalse(by_id["CHK-08"]["passed"])  # unpinned requirements.txt

    def test_sqlite_persistence_and_http_api_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "vaultguard.db"
            store = AuditStore(db_path)
            gw = SpriteGitHubGateway(gateway_base=self.gw_base, mode="sprites_gateway", connection_id="test-conn-123")
            srv = HTTPServer(("127.0.0.1", 0), make_handler(gw, store))
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/audit",
                    data=json.dumps({"repo": "luemeng520-ops/clean-repo"}).encode(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with opener.open(req, timeout=5) as resp:
                    body = json.loads(resp.read().decode())
                self.assertTrue(body["ok"])
                self.assertEqual(body["score"], 100)
                self.assertGreaterEqual(body["audit_id"], 1)

                with opener.open(f"http://127.0.0.1:{port}/api/history", timeout=5) as resp:
                    hist = json.loads(resp.read().decode())
                self.assertEqual(hist["stats"]["total_audits"], 1)
            finally:
                srv.shutdown()
                srv.server_close()

            # Verify SQLite survives server restart (Sprite sleep/wake)
            store2 = AuditStore(db_path)
            self.assertEqual(store2.stats()["total_audits"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
