#!/usr/bin/env python3
"""VaultGuard Sprite — HTTP Server & Interactive Zero-Secret Agent Console (Port 8080)."""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import sys
import time
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from auditor import audit_repository
from gateway_client import SpriteGitHubGateway, run_zero_secret_canary
from storage import AuditStore

HERE = Path(__file__).resolve().parent
INDEX_HTML = HERE / "index.html"
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
BOOT_TS = time.monotonic()


def report_to_markdown(rep: dict[str, Any]) -> str:
    lines = [
        f"# VaultGuard Sprite Security Audit — `{rep['full_name']}`",
        "",
        f"- **Score**: **{rep['score']}/100 ({rep['grade']})** ({rep['passed_checks']}/{rep['total_checks']} checks passed)",
        f"- **Audited**: `{rep['audited_at_utc']}`",
        f"- **Gateway Mode**: `{rep['gateway_mode']}` (Zero secrets inside Sprite VM)",
        "",
        "## Findings",
        "",
        "| Check | Status | Title | Details |",
        "| :--- | :---: | :--- | :--- |",
    ]
    for f in rep.get("findings", []):
        badge = "PASS" if f["passed"] else f["severity"]
        lines.append(f"| `{f['id']}` | **{badge}** | {f['title']} | {f['detail']} |")
    if rep.get("remediation_plan"):
        lines.extend(["", "## Remediation Plan", ""])
        for item in rep["remediation_plan"]:
            lines.append(f"- **[{item['severity']}] `{item['check']}`**: {item['action']}")
    return "\n".join(lines) + "\n"


def make_handler(gateway: SpriteGitHubGateway, store: AuditStore):
    class VaultGuardHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            sys.stderr.write(f"[VaultGuard] {self.address_string()} - {fmt % args}\n")

        def _send_json(self, payload: Any, status: int = 200) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, html: str, status: int = 200) -> None:
            raw = html.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path in ("/", "/index.html"):
                if INDEX_HTML.is_file():
                    self._send_html(INDEX_HTML.read_text(encoding="utf-8"))
                else:
                    self._send_html("<h1>VaultGuard Sprite</h1>", 200)
                return

            if path == "/api/health":
                st = store.stats()
                self._send_json(
                    {
                        "status": "ok",
                        "service": "VaultGuard Sprite",
                        "version": "1.0.0",
                        "hostname": socket.gethostname(),
                        "uptime_s": int(time.monotonic() - BOOT_TS),
                        "gateway_mode": gateway.mode,
                        "gateway_source": gateway.source,
                        "connection_id": gateway.connection_id,
                        "auth_header_sent": False,
                        "storage": st,
                    }
                )
                return

            if path == "/api/canary":
                res = run_zero_secret_canary(gateway, scan_roots=[HERE])
                checked_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                store.save_canary(checked_at, res)
                res["checked_at_utc"] = checked_at
                self._send_json(res)
                return

            if path == "/api/repos":
                # Prefer authenticated /user/repos via Sprites GitHub Connector (public-only unless ALLOW_PRIVATE_REPOS=1)
                allow_priv = os.getenv("ALLOW_PRIVATE_REPOS", "0") == "1"
                q = {"sort": "updated", "per_page": 15, "affiliation": "owner,collaborator"}
                if not allow_priv:
                    q["visibility"] = "public"
                st_r, data, ms = gateway.get_json("/user/repos", q)
                source = "sprites_gateway:/user/repos"
                if st_r != 200 or not isinstance(data, list):
                    fallback_user = os.getenv("VAULTGUARD_DEFAULT_USER", "luemeng520-ops").strip()
                    st_r, data, ms = gateway.get_json(f"/users/{fallback_user}/repos", {"sort": "updated", "per_page": 15})
                    source = f"public:/users/{fallback_user}/repos"
                repos = []
                if st_r == 200 and isinstance(data, list):
                    for r in data:
                        if isinstance(r, dict) and r.get("full_name"):
                            if r.get("private") and not allow_priv:
                                continue
                            repos.append(
                                {
                                    "full_name": r["full_name"],
                                    "private": bool(r.get("private", False)),
                                    "language": r.get("language") or "Multi",
                                    "stars": int(r.get("stargazers_count") or 0),
                                    "updated_at": str(r.get("pushed_at") or r.get("updated_at") or "")[:10],
                                    "description": (r.get("description") or "")[:110],
                                }
                            )
                self._send_json({"ok": st_r == 200, "source": source, "latency_ms": ms, "repos": repos})
                return

            if path == "/api/history":
                self._send_json({"ok": True, "audits": store.list_audits(25), "stats": store.stats()})
                return

            if path.startswith("/api/history/"):
                tail = path.rsplit("/", 1)[-1]
                if tail.isdigit():
                    rep = store.get_audit(int(tail))
                    if rep:
                        rep["markdown"] = report_to_markdown(rep)
                        self._send_json(rep)
                        return
                self._send_json({"ok": False, "error": "Audit not found"}, HTTPStatus.NOT_FOUND)
                return

            if path == "/api/gateway-log":
                self._send_json({"ok": True, "mode": gateway.mode, "calls": list(reversed(gateway.call_log[-25:]))})
                return

            self._send_json({"ok": False, "error": f"Unknown route: {path}"}, HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path != "/api/audit":
                self._send_json({"ok": False, "error": f"Unknown route: {parsed.path}"}, HTTPStatus.NOT_FOUND)
                return

            try:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(min(length, 65_536)).decode("utf-8") if length > 0 else "{}"
                body = json.loads(raw)
            except Exception as exc:
                self._send_json({"ok": False, "error": f"Invalid JSON body: {exc}"}, HTTPStatus.BAD_REQUEST)
                return

            repo_spec = str(body.get("repo", "")).strip()
            if not REPO_RE.match(repo_spec):
                self._send_json(
                    {"ok": False, "error": "Expected `repo` in `owner/name` format (e.g. luemeng520-ops/solscope)"},
                    HTTPStatus.BAD_REQUEST,
                )
                return

            owner, repo = repo_spec.split("/", 1)
            rep = audit_repository(gateway, owner, repo)
            if not rep.get("ok"):
                self._send_json(rep, HTTPStatus.BAD_GATEWAY)
                return
            audit_id = store.save_audit(rep)
            rep["audit_id"] = audit_id
            rep["markdown"] = report_to_markdown(rep)
            self._send_json(rep, HTTPStatus.OK)

    return VaultGuardHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="VaultGuard Sprite — Zero-Secret GitHub Audit Agent")
    parser.add_argument("--host", default=os.getenv("HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.getenv("PORT", "8080")))
    args = parser.parse_args()

    gateway = SpriteGitHubGateway()
    store = AuditStore()
    server = ThreadingHTTPServer((args.host, args.port), make_handler(gateway, store))
    print(
        f"[VaultGuard Sprite] Listening on http://{args.host}:{args.port} | "
        f"gateway_mode={gateway.mode} ({gateway.gateway_base}) | db={store.db_path}",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
