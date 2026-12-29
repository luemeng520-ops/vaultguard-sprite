# VaultGuard Sprite

**Zero-Secret Autonomous GitHub Security & Supply-Chain Audit Agent running live on [Fly.io Sprites](https://fly.io/sprites) for [Fly.io Hack-mas 2026](https://fly.io/hackmas/).**

- **Live Demo (Fly.io Sprite)**: https://vaultguard-sprite-carly.sprites.app
- **GitHub Repository**: https://github.com/luemeng520-ops/vaultguard-sprite

## Why VaultGuard Sprite?

AI agents running in sandboxes routinely leak long-lived GitHub PATs via `.env` files, shell history, or prompt-injected tool calls. **VaultGuard Sprite** runs inside a persistent, hardware-isolated **Fly.io Sprite** (`hackmas:true` label) and routes every GitHub API request through a **Sprites Connector Gateway** (`http://sprite.internal/v1/gateway/github/<connection_id>/...`):

```
[Public Visitor / Browser]
        │  HTTPS
        ▼
[Fly.io Sprite: vaultguard-sprite]  <-- ZERO GitHub tokens in env or disk!
  ├── Python 3.14 stdlib HTTP Server (:8080)
  ├── Persistent NVMe SQLite Audit Ledger (/home/sprite/app/data/vaultguard.db)
  └── Native `sprite-env connectors list` discovery (0 Authorization headers sent!)
        │  http://sprite.internal/v1/gateway/github/<conn_id>/...
        ▼
[Fly.io Sprites Connector Gateway]  <-- Label policy: hackmas:true only; injects OAuth outside VM!
        │  HTTPS (authenticated)
        ▼
[api.github.com]
```

### Key Features

- **Zero Credentials Inside the Sprite**: Zero `GITHUB_TOKEN`, `.env`, or PATs ever enter the VM. Every outbound call sends **no `Authorization` header** — Fly.io authenticates the Sprite cryptographically (enforcing `hackmas:true` label policy) and injects the org-stored OAuth token outside the VM.
- **Built-in Adversarial Leak Canary (`/api/canary`)**: Click **Run Leak Probe** in the live dashboard to simulate a prompt-injected agent scanning `os.environ`, `~/.gitconfig`, `~/.netrc`, and workspace files while verifying live `/user` auth (`200 OK`) and least-privilege OAuth scope blocking (`/user/emails` -> `403`).
- **12-Point Deterministic Repo Security Audit (`/api/audit`)**: Scans recent commit diffs for leaked keys, GitHub Actions supply-chain flags (`pull_request_target`, unpinned `@main`, missing `permissions:`), dependency pinning, `.gitignore` hygiene, `SECURITY.md`, automated tests, and stale PR/issue triage.
- **Persistent Sprite NVMe SQLite Ledger**: Stores audit history and canary proofs on the Sprite's persistent filesystem across sleep/wake cycles and `fly sprites checkpoint` snapshots.
- **Zero External Dependencies**: Pure Python 3 standard library (`urllib`, `sqlite3`, `http.server`) — zero third-party supply-chain bloat.

## Quickstart on Fly.io Sprites

```bash
# 1. Create a labeled Sprite with HTTP endpoint on port 8080
fly sprites create vaultguard-sprite --label hackmas:true --service web:8080:http --skip-console

# 2. Authorize your GitHub Connector for sprites labeled `hackmas:true` in Fly.io Dashboard -> Sprites -> Connectors

# 3. Upload code & register persistent HTTP service
fly sprites file push -s vaultguard-sprite ./ /home/sprite/app
fly sprites services register vaultguard-sprite http --port 8080 --cwd /home/sprite/app --restart always -- python3 /home/sprite/app/server.py --host 0.0.0.0 --port 8080
fly sprites config update vaultguard-sprite --url-auth public
```

## Run Tests Locally

```bash
python3 test_vaultguard.py
```

## License

MIT — see [LICENSE](LICENSE).
