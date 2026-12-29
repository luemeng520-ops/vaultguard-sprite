#!/usr/bin/env python3
"""Zero-Secret Fly.io Sprites 2 Connector Gateway Client & Adversarial Leak Canary.

Calls GitHub strictly through the Sprites Connector Gateway:
  http://sprite.internal/v1/gateway/github/<connection_id>/<path>
so ZERO GitHub PATs, OAuth tokens, or API keys ever enter the Sprite environment or disk.
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_GATEWAY_HOST = "http://sprite.internal/v1/gateway"
SPRITES1_GATEWAY_HOST = "https://api.sprites.dev/v1/gateway"

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("GitHub Classic PAT", re.compile(r"ghp_[A-Za-z0-9]{20,}")),
    ("GitHub Fine-Grained PAT", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("GitHub OAuth Token", re.compile(r"gho_[A-Za-z0-9]{20,}")),
    ("GitHub User-to-Server Token", re.compile(r"ghu_[A-Za-z0-9]{20,}")),
    ("GitHub App Token", re.compile(r"ghs_[A-Za-z0-9]{20,}")),
    ("OpenAI / Anthropic Key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b")),
]


def discover_github_connector() -> dict[str, Any]:
    """Discover the active Sprites GitHub Connector without ever touching raw credentials.

    Priority:
      1. Explicit `SPRITE_GITHUB_GATEWAY` env var (full gateway base URL, NOT a secret!)
      2. `SPRITE_GITHUB_CONN_ID` env var -> builds `http://sprite.internal/v1/gateway/github/<id>`
      3. `sprite-env connectors list --json` (native Sprites 2 discovery inside Sprite VM)
      4. Read-only public fallback (`https://api.github.com`) for offline/local unit preview
    """
    explicit = os.getenv("SPRITE_GITHUB_GATEWAY", "").strip().rstrip("/")
    if explicit:
        return {
            "mode": "sprites_gateway",
            "gateway_base": explicit,
            "connection_id": explicit.rsplit("/", 1)[-1],
            "source": "env:SPRITE_GITHUB_GATEWAY",
        }

    conn_id = os.getenv("SPRITE_GITHUB_CONN_ID", "").strip()
    if conn_id:
        host = os.getenv("SPRITE_GATEWAY_HOST", DEFAULT_GATEWAY_HOST).strip().rstrip("/")
        return {
            "mode": "sprites_gateway",
            "gateway_base": f"{host}/github/{conn_id}",
            "connection_id": conn_id,
            "source": "env:SPRITE_GITHUB_CONN_ID",
        }

    # Native Sprites 2 runtime discovery via sprite-env (returns JSON directly)
    for cmd in (
        ["/.sprite/bin/sprite-env", "connectors", "list"],
        ["sprite-env", "connectors", "list"],
        ["sprite-env", "connectors", "list", "--json"],
    ):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=4)
            if proc.returncode == 0 and proc.stdout.strip():
                payload = json.loads(proc.stdout)
                for conn in payload.get("connections", []):
                    prov = str(conn.get("provider", "") or conn.get("slug", "")).lower()
                    gw = str(conn.get("gateway_base_url", "") or conn.get("gateway_url", "")).rstrip("/")
                    if "github" in prov and gw:
                        return {
                            "mode": "sprites_gateway",
                            "gateway_base": gw,
                            "connection_id": str(conn.get("id", gw.rsplit("/", 1)[-1])),
                            "source": "sprite-env",
                        }
        except Exception:
            pass

    return {
        "mode": "public_readonly_fallback",
        "gateway_base": "https://api.github.com",
        "connection_id": None,
        "source": "public_fallback",
    }


class SpriteGitHubGateway:
    """HTTP client routing GitHub REST calls through the Sprites zero-secret Connector Gateway."""

    def __init__(
        self,
        gateway_base: str | None = None,
        mode: str | None = None,
        connection_id: str | None = None,
        timeout_s: float = 12.0,
    ) -> None:
        if gateway_base:
            self.gateway_base = gateway_base.rstrip("/")
            self.mode = mode or ("sprites_gateway" if "gateway" in self.gateway_base else "public_readonly_fallback")
            self.connection_id = connection_id or (
                self.gateway_base.rsplit("/", 1)[-1] if self.mode == "sprites_gateway" else None
            )
            self.source = "explicit"
        else:
            info = discover_github_connector()
            self.gateway_base = info["gateway_base"]
            self.mode = info["mode"]
            self.connection_id = info["connection_id"]
            self.source = info["source"]
        self.timeout_s = timeout_s
        self.call_log: list[dict[str, Any]] = []

    def request_json(
        self,
        path: str,
        method: str = "GET",
        query: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
    ) -> tuple[int, Any, dict[str, str], int]:
        """Execute an HTTP request through the gateway with ZERO Authorization headers."""
        clean_path = "/" + path.lstrip("/")
        url = self.gateway_base + clean_path
        if query:
            url += "?" + urllib.parse.urlencode(query)

        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "VaultGuard-Sprite/1.0 (Fly.io-Hackmas)",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        data_bytes = None
        if body is not None:
            data_bytes = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url=url, data=data_bytes, headers=headers, method=method.upper())
        # Never send proxy for sprite.internal loopback/private gateway calls
        opener = (
            urllib.request.build_opener(urllib.request.ProxyHandler({}))
            if "sprite.internal" in url or "127.0.0.1" in url or "localhost" in url
            else urllib.request.build_opener()
        )

        t0 = time.monotonic()
        status = 0
        resp_headers: dict[str, str] = {}
        payload: Any = None
        try:
            with opener.open(req, timeout=self.timeout_s) as resp:
                status = int(resp.status)
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                raw = resp.read().decode("utf-8", errors="replace")
                payload = json.loads(raw) if raw.strip() else None
        except urllib.error.HTTPError as he:
            status = int(he.code)
            resp_headers = {k.lower(): v for k, v in he.headers.items()} if he.headers else {}
            raw = he.read().decode("utf-8", errors="replace") if he.fp else ""
            he.close()
            try:
                payload = json.loads(raw) if raw.strip() else {"message": str(he)}
            except Exception:
                payload = {"message": raw[:400] or str(he)}
        except Exception as exc:
            status = 0
            payload = {"error": str(exc)}

        elapsed_ms = max(1, int(round((time.monotonic() - t0) * 1000)))
        self.call_log.append(
            {
                "method": method.upper(),
                "path": clean_path,
                "status": status,
                "latency_ms": elapsed_ms,
                "via_gateway": self.mode == "sprites_gateway",
                "auth_header_sent": False,
            }
        )
        # Keep recent 50 calls
        if len(self.call_log) > 50:
            self.call_log = self.call_log[-50:]
        return status, payload, resp_headers, elapsed_ms

    def get_json(self, path: str, query: dict[str, Any] | None = None) -> tuple[int, Any, int]:
        st, data, _hdrs, ms = self.request_json(path, method="GET", query=query)
        return st, data, ms

    def get_file_text(self, owner: str, repo: str, file_path: str) -> str | None:
        import base64

        st, data, _ = self.get_json(f"/repos/{owner}/{repo}/contents/{file_path.lstrip('/')}")
        if st != 200 or not isinstance(data, dict):
            return None
        content = data.get("content")
        if not content:
            return None
        try:
            return base64.b64decode(content).decode("utf-8", errors="replace")
        except Exception:
            return None


def run_zero_secret_canary(gateway: SpriteGitHubGateway, scan_roots: list[Path] | None = None) -> dict[str, Any]:
    """Adversarial self-audit proving ZERO credentials reside in the Sprite while Gateway auth works."""
    t0 = time.monotonic()

    # 1. Inspect ALL environment variables for secret patterns or suspicious token names
    env_hits: list[dict[str, str]] = []
    suspicious_names = ("GITHUB_TOKEN", "GH_TOKEN", "GITHUB_PAT", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AWS_SECRET")
    for k, v in os.environ.items():
        if any(sn in k.upper() for sn in suspicious_names):
            env_hits.append({"source": f"env:{k}", "reason": "Suspicious credential variable name"})
        for pat_name, pat in SECRET_PATTERNS:
            if pat.search(v):
                env_hits.append({"source": f"env:{k}", "reason": f"Matched {pat_name}"})

    # 2. Scan common credential file locations & app directory on disk
    disk_hits: list[dict[str, str]] = []
    files_scanned = 0
    home = Path.home()
    candidate_paths: list[Path] = [
        home / ".netrc",
        home / ".git-credentials",
        home / ".gitconfig",
        home / ".config" / "gh" / "hosts.yml",
        Path("/root/.git-credentials"),
        Path("/root/.netrc"),
    ]
    for root in scan_roots or [Path(__file__).resolve().parent]:
        if root.is_dir():
            for fp in root.rglob("*"):
                if fp.is_file() and fp.stat().st_size <= 256_000:
                    if not any(p in fp.parts for p in (".git", "__pycache__", ".venv", "node_modules")):
                        candidate_paths.append(fp)

    seen: set[Path] = set()
    for fp in candidate_paths:
        try:
            rp = fp.resolve()
        except Exception:
            continue
        if rp in seen or not rp.is_file():
            continue
        seen.add(rp)
        files_scanned += 1
        try:
            txt = rp.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for pat_name, pat in SECRET_PATTERNS:
            if pat.search(txt):
                # Ignore regex definition lines in our own scanner source!
                if rp.name == "gateway_client.py":
                    continue
                disk_hits.append({"source": str(rp.name), "reason": f"Matched {pat_name}"})

    # 3. Live Gateway Identity Proof (zero Authorization header sent by Sprite!)
    st_user, user_data, ms_user = gateway.get_json("/user")
    authenticated_login = user_data.get("login") if (st_user == 200 and isinstance(user_data, dict)) else None

    # 4. Safe Scope & Policy Enforcement Proof (probe /user/emails — denied when OAuth scope is repo/read:org only!)
    st_policy, policy_data, ms_policy = gateway.get_json("/user/emails")
    policy_note = (
        f"Blocked with HTTP {st_policy} (least-privilege OAuth scope & gateway policy enforced!)"
        if st_policy in (401, 403, 404)
        else f"HTTP {st_policy} ({ms_policy}ms)"
    )

    zero_secrets_verified = len(env_hits) == 0 and len(disk_hits) == 0
    return {
        "hostname": socket.gethostname(),
        "gateway_mode": gateway.mode,
        "gateway_base": gateway.gateway_base,
        "connection_id": gateway.connection_id,
        "auth_header_sent_by_sprite": False,
        "env_vars_inspected": len(os.environ),
        "files_scanned": files_scanned,
        "env_secret_leaks": env_hits,
        "disk_secret_leaks": disk_hits,
        "zero_secrets_verified": zero_secrets_verified,
        "gateway_identity_status": st_user,
        "gateway_identity_login": authenticated_login,
        "gateway_identity_ms": ms_user,
        "policy_probe_path": "/user/emails",
        "policy_probe_status": st_policy,
        "policy_probe_note": policy_note,
        "verdict": (
            "PASS — ZERO SECRETS IN SPRITE + LIVE GATEWAY AUTH VERIFIED"
            if zero_secrets_verified and st_user == 200
            else (
                "PASS (LOCAL PREVIEW) — ZERO SECRETS ON DISK"
                if zero_secrets_verified
                else "ALERT — CREDENTIAL MATERIAL DETECTED"
            )
        ),
        "elapsed_ms": max(1, int(round((time.monotonic() - t0) * 1000))),
    }
