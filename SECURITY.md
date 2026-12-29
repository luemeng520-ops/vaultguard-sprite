# Security Policy

## Architecture & Credential Boundary

**VaultGuard Sprite** is designed around a **zero-secret Sprite VM boundary**:

- No GitHub Personal Access Tokens (PATs), OAuth tokens, or API keys are ever stored in environment variables, `.env` files, `~/.git-credentials`, or disk inside the Fly.io Sprite.
- All GitHub REST requests route through the Fly.io Sprites Connector Gateway (`http://sprite.internal/v1/gateway/github/<connection_id>/...`), where Fly.io authenticates the Sprite cryptographically and injects OAuth credentials outside the VM.
- The public showcase instance enforces read-only public-repository access (`visibility=public`) unless `ALLOW_PRIVATE_REPOS=1` is explicitly enabled on a private Sprite.

## Reporting a Vulnerability

If you discover a security vulnerability in VaultGuard Sprite, please open a private security advisory on GitHub (`luemeng520-ops/vaultguard-sprite`) rather than posting exploit details publicly.
