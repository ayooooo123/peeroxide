"""Shared rebase-proof cutoff and authenticated outside-author/bot detection.

Exemption policy shared by the static audit gates (G2, G3):
1. PR-level grandfathering uses `pull_request.created_at < cutoff`, where `cutoff` is the
   first-parent commit timestamp that landed `.github/workflows/audit-gates.yml` on `base`
   (survives rebases and regular merges; falls back to DEFAULT_CUTOFF_ISO before initial merge).
   Commits are never skipped by author date because authors control `--date` and `git commit --amend`.
2. Bot exemptions trust ONLY authenticated GitHub logins ending in `[bot]` (never unauthenticated
   git author names or emails).
3. Outside-author exemptions compare each commit's authenticated GitHub `author.login` against the
   PR author's login at runtime (never hardcoding any person's name, login, or email).
4. Merge commits stay in scope unless `git merge-tree --write-tree <p1> <p2>` proves the merge
   was conflict-free and its tree matches the automatic merge tree byte-for-byte (catching custom
   conflict resolutions, `--ours`/`--theirs` parent selections, evil merges, and octopus merges).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_CUTOFF_ISO = "2026-12-08T14:00:00Z"
WORKFLOW_RELPATH = ".github/workflows/audit-gates.yml"


def parse_iso_utc(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def run_git(root: Path, args: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", *args],
        cwd=root,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed ({proc.returncode}): {proc.stderr.strip()}")
    return proc


def effective_cutoff(
    root: Path,
    base: str | None,
    workflow_relpath: str = WORKFLOW_RELPATH,
    cutoff_override: str | None = None,
) -> tuple[datetime, str]:
    """Return (cutoff_datetime, source_description).

    Uses `--first-parent -m --diff-filter=A` on `base` so regular (`--no-ff`) merges report the
    timestamp when the workflow reached `main`, not the earlier side-branch commit date.
    Before initial merge (on the gate's own PR), falls back to DEFAULT_CUTOFF_ISO.
    """
    if cutoff_override:
        return parse_iso_utc(cutoff_override), f"explicit override ({cutoff_override})"
    if base:
        proc = run_git(
            root,
            [
                "log",
                "--first-parent",
                "-m",
                "--diff-filter=A",
                "--format=%cI",
                "-1",
                base,
                "--",
                workflow_relpath,
            ],
            check=False,
        )
        added_iso = proc.stdout.strip().splitlines()[0].strip() if proc.stdout.strip() else ""
        if proc.returncode == 0 and added_iso:
            return parse_iso_utc(added_iso), f"{workflow_relpath} landed on base ({added_iso})"
    return parse_iso_utc(DEFAULT_CUTOFF_ISO), f"default cutoff ({DEFAULT_CUTOFF_ISO})"


def github_api_get(url: str, token: str | None) -> Any:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "peartube-audit-gates",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def github_api_paginate(url: str, token: str | None) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    page = 1
    sep = "&" if "?" in url else "?"
    while True:
        page_url = f"{url}{sep}per_page=100&page={page}"
        batch = github_api_get(page_url, token)
        if not isinstance(batch, list) or not batch:
            break
        items.extend(batch)
        if len(batch) < 100:
            break
        page += 1
    return items


def is_authenticated_bot_login(login: str | None) -> bool:
    """Return True only when an authenticated GitHub login ends with `[bot]`."""
    return bool(login and login.strip().lower().endswith("[bot]"))


@dataclass
class CommitInfo:
    sha: str
    subject: str
    message: str
    author_date: datetime
    author_name: str
    author_email: str
    author_login: str | None
    is_merge: bool = False
    merge_edited_files: list[str] = field(default_factory=list)
    skip_reason: str | None = None


@dataclass
class PrScope:
    is_pr: bool
    pr_number: int | None
    pr_created_at: datetime | None
    pr_author_login: str | None
    base_sha: str
    head_sha: str
    cutoff: datetime
    cutoff_source: str
    exempt_reason: str | None
    commits: list[CommitInfo]
    in_scope_commits: list[CommitInfo]
    skipped_commits: list[CommitInfo]
    in_scope_files: set[str] | None
    repo_full_name: str | None = None
    api_url: str | None = None

    @property
    def all_commits_exempt(self) -> bool:
        return bool(self.commits) and not self.in_scope_commits


def is_provably_clean_merge(root: Path, sha: str, parents: list[str]) -> bool:
    """Return True only when a 2-parent merge is provably conflict-free and identical to the auto-merge tree."""
    if len(parents) != 2:
        return False
    mt = run_git(root, ["merge-tree", "--write-tree", parents[0], parents[1]], check=False)
    if mt.returncode != 0:
        return False
    lines = [ln.strip() for ln in mt.stdout.splitlines() if ln.strip()]
    if not lines:
        return False
    clean_tree = lines[0]
    actual = run_git(root, ["rev-parse", f"{sha}^{{tree}}"], check=False)
    if actual.returncode != 0:
        return False
    return bool(clean_tree and clean_tree == actual.stdout.strip())


def merge_commit_local_files(root: Path, sha: str, parents: list[str]) -> list[str]:
    """Return files modified by conflict resolutions or local edits in an in-scope merge commit (NUL-safe)."""
    files: set[str] = set()
    proc = run_git(root, ["diff-tree", "--cc", "--no-commit-id", "--name-only", "-r", "-z", sha], check=False)
    for raw in proc.stdout.split("\0"):
        if raw:
            files.add(os.path.normpath(raw).replace("\\", "/"))
    if len(parents) == 2:
        # Also include conflicted paths from merge-tree (covers --ours / --theirs parent selections).
        mt = run_git(root, ["merge-tree", "--write-tree", "--name-only", "-z", parents[0], parents[1]], check=False)
        if mt.returncode != 0:
            # Output format: <tree>\0<conflicted1>\0<conflicted2>\0\0<messages>
            parts = mt.stdout.split("\0")
            for raw in parts[1:]:
                if not raw:
                    break
                files.add(os.path.normpath(raw).replace("\\", "/"))
        if not files:
            diff_p1 = run_git(root, ["diff", "--no-renames", "--name-only", "-z", parents[0], sha], check=False)
            for raw in diff_p1.stdout.split("\0"):
                if raw:
                    files.add(os.path.normpath(raw).replace("\\", "/"))
    return sorted(files)


def load_git_commits(root: Path, base: str, head: str) -> list[CommitInfo]:
    """Read commits in base..head, skipping only provably clean automatic merges."""
    fmt = "%H%x1f%P%x1f%aI%x1f%an%x1f%ae%x1f%s%x1f%B%x1e"
    proc = run_git(root, ["rev-list", "--reverse", f"--format={fmt}", f"{base}..{head}"])
    commits: list[CommitInfo] = []
    for record in proc.stdout.split("\x1e"):
        record = record.strip("\r\n")
        if not record:
            continue
        if record.startswith("commit "):
            _, _, record = record.partition("\n")
        parts = record.split("\x1f")
        if len(parts) < 7:
            continue
        sha, parents_raw, author_iso, author_name, author_email, subject, body = parts[:7]
        sha = sha.strip()
        parents = [p for p in parents_raw.strip().split() if p]
        is_merge = len(parents) >= 2
        merge_files: list[str] = []
        if is_merge:
            if is_provably_clean_merge(root, sha, parents):
                continue
            merge_files = merge_commit_local_files(root, sha, parents)
        commits.append(
            CommitInfo(
                sha=sha,
                subject=subject.strip(),
                message=body,
                author_date=parse_iso_utc(author_iso.strip()),
                author_name=author_name.strip(),
                author_email=author_email.strip(),
                author_login=None,
                is_merge=is_merge,
                merge_edited_files=merge_files,
            )
        )
    return commits


def files_touched_by_commits(root: Path, commits: list[CommitInfo]) -> set[str]:
    touched: set[str] = set()
    for commit in commits:
        if commit.is_merge:
            touched.update(commit.merge_edited_files)
            continue
        proc = run_git(
            root,
            ["diff-tree", "--no-commit-id", "--name-only", "-r", "--root", "-z", commit.sha],
            check=False,
        )
        # With -z, diff-tree outputs "<sha>\0<file1>\0<file2>\0" (or just "<file1>\0..." with --no-commit-id).
        for raw in proc.stdout.split("\0"):
            if raw:
                touched.add(os.path.normpath(raw).replace("\\", "/"))
    return touched


def evaluate_pr_scope(
    root: Path,
    base: str | None = None,
    head: str | None = None,
    *,
    event_path: str | None = None,
    token: str | None = None,
    pr_created_at_override: str | None = None,
    pr_author_override: str | None = None,
    commits_json_override: str | None = None,
    cutoff_override: str | None = None,
    workflow_relpath: str = WORKFLOW_RELPATH,
) -> PrScope:
    event: dict[str, Any] = {}
    if event_path and Path(event_path).is_file():
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))

    pr = event.get("pull_request")
    repo_full_name = os.environ.get("GITHUB_REPOSITORY") or (event.get("repository") or {}).get("full_name")
    api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")

    if pr and token and repo_full_name and pr.get("number"):
        try:
            pr = github_api_get(f"{api_url}/repos/{repo_full_name}/pulls/{pr['number']}", token)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            print(
                f"audit_exemption: warning: could not refresh PR via API ({exc}); using event payload",
                file=sys.stderr,
            )

    is_pr = bool(pr) or any(x is not None for x in (pr_created_at_override, pr_author_override))
    pr_number = int(pr["number"]) if pr and pr.get("number") is not None else None
    pr_created_raw = pr_created_at_override or (pr.get("created_at") if pr else None)
    pr_created_at = parse_iso_utc(pr_created_raw) if pr_created_raw else None
    pr_author_login = pr_author_override or ((pr.get("user") or {}).get("login") if pr else None)

    base_ref = base or ((pr.get("base") or {}).get("sha") if pr else None) or event.get("before") or ""
    head_ref = head or ((pr.get("head") or {}).get("sha") if pr else None) or "HEAD"
    head_sha = run_git(root, ["rev-parse", head_ref]).stdout.strip()
    base_sha = run_git(root, ["rev-parse", base_ref]).stdout.strip() if base_ref else ""

    cutoff, cutoff_source = effective_cutoff(root, base_sha or None, workflow_relpath, cutoff_override)

    exempt_reason: str | None = None
    if is_authenticated_bot_login(pr_author_login):
        exempt_reason = f"PR author '{pr_author_login}' is an authenticated bot"
    elif pr_created_at is not None and pr_created_at < cutoff:
        exempt_reason = (
            f"PR created at {pr_created_at.isoformat()} before gate cutoff "
            f"{cutoff.isoformat()} ({cutoff_source})"
        )

    commits = load_git_commits(root, base_sha, head_sha) if base_sha else []

    api_commits: list[dict[str, Any]] = []
    if commits_json_override:
        api_commits = json.loads(Path(commits_json_override).read_text(encoding="utf-8"))
    elif pr_number and repo_full_name and token:
        try:
            api_commits = github_api_paginate(
                f"{api_url}/repos/{repo_full_name}/pulls/{pr_number}/commits",
                token,
            )
        except (urllib.error.URLError, OSError, ValueError) as exc:
            print(f"audit_exemption: warning: could not fetch PR commits via API ({exc})", file=sys.stderr)

    login_by_sha: dict[str, str | None] = {}
    for entry in api_commits:
        sha = entry.get("sha")
        if sha:
            author_obj = entry.get("author") or {}
            login_by_sha[sha] = author_obj.get("login")

    in_scope: list[CommitInfo] = []
    skipped: list[CommitInfo] = []
    for commit in commits:
        commit.author_login = login_by_sha.get(commit.sha)
        if is_authenticated_bot_login(commit.author_login):
            commit.skip_reason = f"authenticated bot commit ({commit.author_login})"
            skipped.append(commit)
        elif (
            pr_author_login
            and commit.author_login
            and commit.author_login.lower() != pr_author_login.lower()
        ):
            commit.skip_reason = f"outside author '{commit.author_login}' != PR author '{pr_author_login}'"
            skipped.append(commit)
        else:
            in_scope.append(commit)

    in_scope_files: set[str] | None = None
    if is_pr and skipped and in_scope:
        in_scope_files = files_touched_by_commits(root, in_scope)

    return PrScope(
        is_pr=is_pr,
        pr_number=pr_number,
        pr_created_at=pr_created_at,
        pr_author_login=pr_author_login,
        base_sha=base_sha,
        head_sha=head_sha,
        cutoff=cutoff,
        cutoff_source=cutoff_source,
        exempt_reason=exempt_reason,
        commits=commits,
        in_scope_commits=in_scope,
        skipped_commits=skipped,
        in_scope_files=in_scope_files,
        repo_full_name=repo_full_name,
        api_url=api_url,
    )
