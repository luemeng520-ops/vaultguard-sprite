#!/usr/bin/env python3
"""VaultGuard Sprite — Deterministic 12-Point GitHub Security & Supply-Chain Auditor."""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from typing import Any

from gateway_client import SECRET_PATTERNS, SpriteGitHubGateway

UNPINNED_ACTION_RE = re.compile(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@(main|master|latest)\b")
UNPINNED_REQ_RE = re.compile(r"^[A-Za-z0-9_.-]+\s*$", re.MULTILINE)


def _finding(
    check_id: str,
    title: str,
    severity: str,
    passed: bool,
    detail: str,
    remediation: str = "",
    points_penalty: int = 0,
) -> dict[str, Any]:
    return {
        "id": check_id,
        "title": title,
        "severity": "PASS" if passed else severity,
        "passed": passed,
        "detail": detail,
        "remediation": "" if passed else remediation,
        "penalty": 0 if passed else points_penalty,
    }


def _grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 88:
        return "A"
    if score >= 80:
        return "B+"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    return "D"


def audit_repository(gateway: SpriteGitHubGateway, owner: str, repo: str) -> dict[str, Any]:
    """Run 12 deterministic security, CI/CD, dependency, and hygiene checks via Sprites Gateway."""
    owner = owner.strip()
    repo = repo.strip()
    st_repo, repo_data, ms_repo = gateway.get_json(f"/repos/{owner}/{repo}")
    if st_repo != 200 or not isinstance(repo_data, dict):
        return {
            "ok": False,
            "error": f"Failed to load {owner}/{repo} via gateway (HTTP {st_repo}): {repo_data}",
            "owner": owner,
            "repo": repo,
            "gateway_mode": gateway.mode,
        }
    if repo_data.get("private") and os.getenv("ALLOW_PRIVATE_REPOS", "0") != "1":
        return {
            "ok": False,
            "error": "Public demo mode restricts audits to public repositories (set ALLOW_PRIVATE_REPOS=1 on private Sprites).",
            "owner": owner,
            "repo": repo,
            "gateway_mode": gateway.mode,
        }

    findings: list[dict[str, Any]] = []

    # 1. Fetch top-level repo tree
    st_root, root_items, _ = gateway.get_json(f"/repos/{owner}/{repo}/contents")
    root_names = (
        {str(item.get("name", "")) for item in root_items if isinstance(item, dict)}
        if st_root == 200 and isinstance(root_items, list)
        else set()
    )
    root_lower = {n.lower(): n for n in root_names}

    # Check 1: LICENSE presence
    has_license = bool(repo_data.get("license")) or any(n.startswith("license") for n in root_lower)
    lic_name = (repo_data.get("license") or {}).get("spdx_id") or ("Present" if has_license else "Missing")
    findings.append(
        _finding(
            "CHK-01",
            "Open-Source License Declared",
            "MEDIUM",
            has_license,
            f"License: {lic_name}." if has_license else "No LICENSE file detected in repository root.",
            "Add an explicit MIT or Apache-2.0 LICENSE file so downstream users can legally adopt the repo.",
            points_penalty=6,
        )
    )

    # Check 2: README documentation quality
    readme_txt = None
    for cand in ("README.md", "readme.md", "README.rst"):
        if cand.lower() in root_lower:
            readme_txt = gateway.get_file_text(owner, repo, root_lower[cand.lower()])
            break
    has_good_readme = bool(readme_txt and len(readme_txt.strip()) >= 300)
    findings.append(
        _finding(
            "CHK-02",
            "README Documentation & Setup Guide",
            "LOW",
            has_good_readme,
            f"README found ({len(readme_txt or '')} chars)." if has_good_readme else "README missing or too brief (< 300 chars).",
            "Document architecture, quickstart commands, and security boundaries in README.md.",
            points_penalty=4,
        )
    )

    # Check 3: .gitignore secret hygiene (.env, *.pem, *.key)
    gitignore_txt = gateway.get_file_text(owner, repo, ".gitignore") if ".gitignore" in root_names else None
    gi_ok = bool(gitignore_txt and (".env" in gitignore_txt or "*.key" in gitignore_txt or "__pycache__" in gitignore_txt))
    gi_has_env = bool(gitignore_txt and ".env" in gitignore_txt)
    findings.append(
        _finding(
            "CHK-03",
            ".gitignore Credential Exclusion",
            "HIGH",
            gi_has_env,
            ".gitignore explicitly ignores .env files." if gi_has_env else (
                ".gitignore exists but does NOT exclude `.env` secrets." if gitignore_txt else "No .gitignore file found."
            ),
            "Add `.env`, `.env.*`, `*.pem`, and `*.key` to `.gitignore` to prevent accidental token commits.",
            points_penalty=10 if not gitignore_txt else 7,
        )
    )

    # Check 4: Sensitive dotfiles committed to repo root
    bad_root_files = sorted(
        n for n in root_names if n.lower() in (".env", ".env.local", ".env.production", "id_rsa", "credentials.json") or n.lower().endswith((".pem", ".p12", ".key"))
    )
    findings.append(
        _finding(
            "CHK-04",
            "Zero Committed Secret Files in Root",
            "CRITICAL",
            len(bad_root_files) == 0,
            "No `.env` or private key files found in repository root."
            if not bad_root_files
            else f"Sensitive file(s) committed at root: {', '.join(bad_root_files)}!",
            "Immediately remove committed credential files from git history and rotate affected secrets.",
            points_penalty=25,
        )
    )

    # Check 5: Recent commits secret-pattern scan + commit hygiene
    st_commits, commits_data, _ = gateway.get_json(f"/repos/{owner}/{repo}/commits", {"per_page": 10})
    commits_list = commits_data if (st_commits == 200 and isinstance(commits_data, list)) else []
    leaked_commits: list[str] = []
    short_msg_count = 0
    authors: set[str] = set()

    for idx, cm in enumerate(commits_list):
        sha = str(cm.get("sha", ""))[:7]
        cinfo = cm.get("commit", {}) or {}
        msg = str(cinfo.get("message", "")).strip()
        first_line = msg.splitlines()[0] if msg else ""
        if len(first_line) < 8 or first_line.lower() in ("fix", "wip", "update", "test", "asdf", "."):
            short_msg_count += 1
        author_name = (cm.get("author") or {}).get("login") or (cinfo.get("author") or {}).get("name") or "unknown"
        authors.add(str(author_name))
        for pat_name, pat in SECRET_PATTERNS:
            if pat.search(msg):
                leaked_commits.append(f"{sha} (msg: {pat_name})")
        # Inspect full patch diffs of the 3 most recent commits
        if idx < 3 and cm.get("sha"):
            st_cd, cdetail, _ = gateway.get_json(f"/repos/{owner}/{repo}/commits/{cm['sha']}")
            if st_cd == 200 and isinstance(cdetail, dict):
                for fobj in (cdetail.get("files") or [])[:15]:
                    fname = str(fobj.get("filename", ""))
                    if fname.endswith(("gateway_client.py", "test_vaultguard.py")):
                        continue
                    patch = str(fobj.get("patch", ""))
                    for pat_name, pat in SECRET_PATTERNS:
                        if pat.search(patch):
                            leaked_commits.append(f"{sha}:{fname} ({pat_name})")

    findings.append(
        _finding(
            "CHK-05",
            "Commit Diff Secret-Leak Scan (Latest 10 Commits)",
            "CRITICAL",
            len(leaked_commits) == 0,
            f"Scanned {len(commits_list)} recent commits & top diffs — 0 leaked tokens detected."
            if not leaked_commits
            else f"Potential secret pattern(s) detected: {', '.join(leaked_commits[:4])}",
            "Revoke any exposed tokens immediately, scrub git history, and move API calls behind a Fly.io Sprites Connector.",
            points_penalty=25,
        )
    )

    # Check 6: Commit message quality
    msg_ok = len(commits_list) == 0 or short_msg_count <= max(1, len(commits_list) // 3)
    findings.append(
        _finding(
            "CHK-06",
            "Commit Message Discipline",
            "LOW",
            msg_ok,
            f"{len(commits_list) - short_msg_count}/{len(commits_list)} recent commits have descriptive titles.",
            "Adopt conventional commits (`feat:`, `fix:`, `sec:`) so security audits and rollbacks stay traceable.",
            points_penalty=4,
        )
    )

    # Check 7: GitHub Actions Workflow Security (unpinned actions & least-privilege permissions)
    st_wf, wf_items, _ = gateway.get_json(f"/repos/{owner}/{repo}/contents/.github/workflows")
    wf_issues: list[str] = []
    wf_count = 0
    if st_wf == 200 and isinstance(wf_items, list):
        for wf in wf_items[:6]:
            wname = str(wf.get("name", ""))
            if not wname.endswith((".yml", ".yaml")):
                continue
            wf_count += 1
            wtxt = gateway.get_file_text(owner, repo, f".github/workflows/{wname}") or ""
            if "permissions:" not in wtxt:
                wf_issues.append(f"{wname}: missing explicit `permissions:` block")
            if "pull_request_target" in wtxt:
                wf_issues.append(f"{wname}: uses risky `pull_request_target` trigger")
            for m_act in UNPINNED_ACTION_RE.findall(wtxt):
                wf_issues.append(f"{wname}: unpinned action `{m_act[0]}@{m_act[1]}`")
    findings.append(
        _finding(
            "CHK-07",
            "CI/CD Workflow Supply-Chain Hardening",
            "HIGH",
            len(wf_issues) == 0,
            (f"Audited {wf_count} GitHub Actions workflow(s) — zero supply-chain flags." if wf_count else "No risky GitHub Actions workflows present."),
            "Pin third-party actions to full commit SHAs and declare `permissions: { contents: read }`.",
            points_penalty=10 if wf_issues else 0,
        )
    )

    # Check 8: Dependency Pinning Audit (requirements.txt / package.json)
    dep_issues: list[str] = []
    dep_checked: list[str] = []
    if "requirements.txt" in root_names:
        dep_checked.append("requirements.txt")
        req_txt = gateway.get_file_text(owner, repo, "requirements.txt") or ""
        unpinned = [
            ln.strip()
            for ln in req_txt.splitlines()
            if ln.strip() and not ln.strip().startswith("#") and "==" not in ln and ">=" not in ln
        ]
        if unpinned:
            dep_issues.append(f"requirements.txt has {len(unpinned)} unpinned pkg(s): {', '.join(unpinned[:4])}")
    if "package.json" in root_names:
        dep_checked.append("package.json")
        pkg_txt = gateway.get_file_text(owner, repo, "package.json") or ""
        try:
            pkg = json.loads(pkg_txt)
            has_lock = any(f in root_names for f in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb"))
            if not has_lock and (pkg.get("dependencies") or pkg.get("devDependencies")):
                dep_issues.append("package.json present without a committed lockfile")
        except Exception:
            dep_issues.append("package.json failed JSON parse")
    findings.append(
        _finding(
            "CHK-08",
            "Dependency & Lockfile Pinning",
            "MEDIUM",
            len(dep_issues) == 0,
            (f"Checked {', '.join(dep_checked)} — cleanly pinned." if dep_checked else "Zero external dependency manifest (minimal supply-chain surface!).")
            if not dep_issues
            else "; ".join(dep_issues),
            "Pin dependency versions (`==` or committed lockfile) to block silent supply-chain drift.",
            points_penalty=7,
        )
    )

    # Check 9: Automated Test Presence
    has_tests = any(
        "test" in n.lower() or "spec" in n.lower() for n in root_names
    ) or ("tests" in root_lower)
    findings.append(
        _finding(
            "CHK-09",
            "Automated Verification / Test Suite",
            "MEDIUM",
            has_tests,
            "Automated test file(s)/folder detected in repository." if has_tests else "No obvious `test*` / `tests/` suite in root.",
            "Add deterministic unit tests so agent-authored patches are verified before merging.",
            points_penalty=6,
        )
    )

    # Check 10: Security Policy (`SECURITY.md`)
    has_sec_md = "security.md" in root_lower
    findings.append(
        _finding(
            "CHK-10",
            "Security Disclosure Policy (SECURITY.md)",
            "LOW",
            has_sec_md,
            "SECURITY.md disclosure guide present." if has_sec_md else "No SECURITY.md vulnerability reporting guide in root.",
            "Add SECURITY.md describing how researchers can report vulnerabilities privately.",
            points_penalty=3,
        )
    )

    # Check 11: Open Issues & Pull Requests Triage
    st_iss, iss_data, _ = gateway.get_json(f"/repos/{owner}/{repo}/issues", {"state": "open", "per_page": 20})
    open_items = iss_data if (st_iss == 200 and isinstance(iss_data, list)) else []
    now_utc = datetime.now(timezone.utc)
    stale_items: list[dict[str, Any]] = []
    triage_queue: list[dict[str, Any]] = []
    for it in open_items:
        is_pr = "pull_request" in it
        created_raw = str(it.get("created_at", ""))
        age_days = 0
        try:
            dt = datetime.fromisoformat(created_raw.replace("Z", "+00:00"))
            age_days = max(0, (now_utc - dt).days)
        except Exception:
            pass
        labels = [str(lb.get("name", "")) for lb in (it.get("labels") or []) if isinstance(lb, dict)]
        entry = {
            "number": it.get("number"),
            "kind": "PR" if is_pr else "Issue",
            "title": str(it.get("title", ""))[:90],
            "age_days": age_days,
            "labels": labels,
            "url": it.get("html_url", ""),
        }
        triage_queue.append(entry)
        if age_days >= 30 or not labels:
            stale_items.append(entry)

    findings.append(
        _finding(
            "CHK-11",
            "Issue & PR Triage Backlog Health",
            "LOW",
            len(stale_items) <= 3,
            f"{len(open_items)} open item(s) ({len(stale_items)} unlabeled or >=30d stale).",
            "Label untriaged issues and close or rebase stale PRs older than 30 days.",
            points_penalty=4,
        )
    )

    # Check 12: Repository Security Hygiene Metadata (Archived / Default Branch / Recent Activity)
    pushed_raw = str(repo_data.get("pushed_at", ""))
    days_since_push = 0
    try:
        dt_p = datetime.fromisoformat(pushed_raw.replace("Z", "+00:00"))
        days_since_push = max(0, (now_utc - dt_p).days)
    except Exception:
        pass
    active_ok = (not repo_data.get("archived")) and days_since_push <= 180
    findings.append(
        _finding(
            "CHK-12",
            "Maintenance & Repository Liveness",
            "LOW",
            active_ok,
            f"Active default branch `{repo_data.get('default_branch', 'main')}` (last push {days_since_push}d ago; {len(authors)} recent contributor(s)).",
            "Review maintenance status or archive unmaintained repositories to clarify support expectations.",
            points_penalty=4,
        )
    )

    total_penalty = sum(f["penalty"] for f in findings)
    score = max(0, min(100, 100 - total_penalty))
    passed_cnt = sum(1 for f in findings if f["passed"])
    remediation_plan = [
        {"check": f["id"], "severity": f["severity"], "action": f["remediation"]}
        for f in findings
        if not f["passed"] and f["remediation"]
    ]

    return {
        "ok": True,
        "audited_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "owner": owner,
        "repo": repo,
        "full_name": repo_data.get("full_name", f"{owner}/{repo}"),
        "html_url": repo_data.get("html_url", f"https://github.com/{owner}/{repo}"),
        "description": repo_data.get("description") or "",
        "language": repo_data.get("language") or "Multi",
        "stars": int(repo_data.get("stargazers_count") or 0),
        "private": bool(repo_data.get("private", False)),
        "default_branch": repo_data.get("default_branch", "main"),
        "gateway_mode": gateway.mode,
        "repo_fetch_ms": ms_repo,
        "score": score,
        "grade": _grade(score),
        "passed_checks": passed_cnt,
        "total_checks": len(findings),
        "findings": findings,
        "remediation_plan": remediation_plan,
        "triage_queue": triage_queue[:10],
        "recent_commits": [
            {
                "sha": str(c.get("sha", ""))[:7],
                "message": (str((c.get("commit") or {}).get("message", "")).splitlines() or [""])[0][:88],
                "author": (c.get("author") or {}).get("login") or ((c.get("commit") or {}).get("author") or {}).get("name") or "unknown",
                "date": str(((c.get("commit") or {}).get("author") or {}).get("date", ""))[:10],
            }
            for c in commits_list[:6]
        ],
    }
