#!/usr/bin/env python3
"""Control and regression tests for the static audit gate scripts (G2, G3).

Runs in CI via `python3 -m unittest scripts/ci/test_audit_gates.py`.
Every test builds temporary git fixtures in a scratch directory and invokes the real gate scripts.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

from audit_exemption import effective_cutoff, parse_iso_utc  # noqa: E402


def run_cmd(
    cmd: list[str],
    cwd: Path,
    *,
    env: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        env=merged,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def git_init(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    run_cmd(["git", "init", "-b", "main"], repo)
    run_cmd(["git", "config", "user.name", "Test Author"], repo)
    run_cmd(["git", "config", "user.email", "test@example.invalid"], repo)
    run_cmd(["git", "config", "commit.gpgsign", "false"], repo)


def git_commit(
    repo: Path,
    files: dict[str, str],
    message: str,
    *,
    author_date: str,
    committer_date: str | None = None,
    author_name: str = "Test Author",
    author_email: str = "test@example.invalid",
) -> str:
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        run_cmd(["git", "add", "-f", rel], repo)
    env = {
        "GIT_AUTHOR_DATE": author_date,
        "GIT_COMMITTER_DATE": committer_date or author_date,
        "GIT_AUTHOR_NAME": author_name,
        "GIT_AUTHOR_EMAIL": author_email,
        "GIT_COMMITTER_NAME": author_name,
        "GIT_COMMITTER_EMAIL": author_email,
    }
    run_cmd(["git", "commit", "--no-verify", "-m", message], repo, env=env)
    return run_cmd(["git", "rev-parse", "HEAD"], repo).stdout.strip()


def make_baseline(files: dict[str, dict[str, int]], *, gate: str = "G2", tool: str = "ast-grep") -> str:
    total = sum(sum(rm.values()) for rm in files.values())
    doc = {
        "schema_version": 1,
        "gate": gate,
        "tool": tool,
        "rules": ["no-empty-catch"],
        "total": total,
        "files": files,
    }
    return json.dumps(doc, indent=2) + "\n"


def make_ast_grep_json(findings: list[tuple[str, int, str]]) -> str:
    lines = []
    for file_path, line, rule_id in findings:
        lines.append(
            json.dumps(
                {
                    "file": file_path,
                    "ruleId": rule_id,
                    "severity": "error",
                    "message": f"Violation of {rule_id}",
                    "range": {"start": {"line": line - 1, "column": 0}},
                }
            )
        )
    return "\n".join(lines) + ("\n" if lines else "")


class AuditGatesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="audit-gates-test-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_script(self, script_name: str, args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
        return run_cmd(
            [sys.executable, str(SCRIPTS_DIR / script_name), *args],
            cwd=cwd,
            env={"GITHUB_ACTIONS": "false", "GITHUB_TOKEN": ""},
            check=False,
        )

    def _setup_gate_repo(self) -> tuple[Path, str]:
        """Create a repo with audit-gates.yml landed on main at 2026-12-08T18:00:00Z via --no-ff merge."""
        repo = self.tmp / "repo"
        git_init(repo)
        git_commit(
            repo,
            {"src/app.js": "export function ok() { return 1 }\n"},
            "Initial commit",
            author_date="2026-12-01T10:00:00Z",
        )
        run_cmd(["git", "checkout", "-b", "add-gates"], repo)
        git_commit(
            repo,
            {
                ".github/workflows/audit-gates.yml": "name: Audit Gates\n",
                ".github/baselines/g2.json": make_baseline({"src/app.js": {"no-empty-catch": 1}}),
            },
            "Add audit gates\n\nModel: gemini-4-neon",
            author_date="2026-12-08T14:00:00Z",
            committer_date="2026-12-08T14:00:00Z",
        )
        run_cmd(["git", "checkout", "main"], repo)
        run_cmd(
            ["git", "merge", "--no-ff", "--no-verify", "add-gates", "-m", "Merge audit gates"],
            repo,
            env={
                "GIT_AUTHOR_DATE": "2026-12-08T18:00:00Z",
                "GIT_COMMITTER_DATE": "2026-12-08T18:00:00Z",
            },
        )
        base_sha = run_cmd(["git", "rev-parse", "HEAD"], repo).stdout.strip()
        return repo, base_sha

    def test_first_parent_merge_cutoff_uses_merge_date_not_branch_date(self) -> None:
        repo, base_sha = self._setup_gate_repo()
        cutoff, _ = effective_cutoff(repo, base_sha)
        self.assertEqual(cutoff, parse_iso_utc("2026-12-08T18:00:00Z"))

    def test_g2_does_not_skip_old_author_date_on_post_cutoff_pr(self) -> None:
        """Amending an old-author-date commit on a new PR must FAIL G2."""
        repo, base_sha = self._setup_gate_repo()
        run_cmd(["git", "checkout", "-b", "amended-old-date"], repo)
        head = git_commit(
            repo,
            {"src/app.js": "try { work() } catch (e) {}\n"},
            "Amended commit with old author date",
            author_date="2026-12-07T12:00:00Z",
            committer_date="2026-12-09T10:00:00Z",
        )
        findings_json = self.tmp / "findings.json"
        findings_json.write_text(
            make_ast_grep_json([
                ("src/app.js", 1, "no-empty-catch"),
                ("src/app.js", 2, "no-empty-catch"),
            ]),
            encoding="utf-8",
        )
        commits_json = self.tmp / "commits.json"
        commits_json.write_text(
            json.dumps([{"sha": head, "author": {"login": "maintainer"}}]),
            encoding="utf-8",
        )

        # G2 MUST FAIL even though commit author date predates cutoff.
        proc_g2 = self._run_script(
            "check_audit_baseline.py",
            [
                "--repo-dir", str(repo),
                "--gate", "G2",
                "--tool", "ast-grep",
                "--baseline", ".github/baselines/g2.json",
                "--rule", "no-empty-catch",
                "--input-json", str(findings_json),
                "--base", base_sha,
                "--head", head,
                "--pr-created-at", "2026-12-09T10:00:00Z",
                "--pr-author", "maintainer",
                "--commits-json", str(commits_json),
            ],
            repo,
        )
        self.assertEqual(proc_g2.returncode, 1, proc_g2.stdout + proc_g2.stderr)
        self.assertIn("baseline regression", proc_g2.stderr)

    def test_baseline_ratchet_runs_before_exemptions_and_fails_closed(self) -> None:
        """Must-fix #4: pre-cutoff PRs, bot PRs, and corrupt baselines cannot bypass the ratchet."""
        repo, base_sha = self._setup_gate_repo()
        run_cmd(["git", "checkout", "-b", "inflate-baseline"], repo)
        head = git_commit(
            repo,
            {".github/baselines/g2.json": make_baseline({"src/app.js": {"no-empty-catch": 2}})},
            "Inflate baseline",
            author_date="2026-12-07T10:00:00Z",
        )
        findings_json = self.tmp / "empty.json"
        findings_json.write_text("", encoding="utf-8")

        # Pre-cutoff grandfathered PR inflating baseline -> MUST FAIL (rc=1).
        proc_old = self._run_script(
            "check_audit_baseline.py",
            [
                "--repo-dir", str(repo),
                "--gate", "G2",
                "--tool", "ast-grep",
                "--baseline", ".github/baselines/g2.json",
                "--rule", "no-empty-catch",
                "--input-json", str(findings_json),
                "--base", base_sha,
                "--head", head,
                "--pr-created-at", "2026-12-07T10:00:00Z",
                "--pr-author", "maintainer",
            ],
            repo,
        )
        self.assertEqual(proc_old.returncode, 1, proc_old.stdout + proc_old.stderr)
        self.assertIn("baseline file .github/baselines/g2.json grew", proc_old.stderr)

        # Authenticated bot PR inflating baseline -> MUST FAIL (rc=1).
        proc_bot = self._run_script(
            "check_audit_baseline.py",
            [
                "--repo-dir", str(repo),
                "--gate", "G2",
                "--tool", "ast-grep",
                "--baseline", ".github/baselines/g2.json",
                "--rule", "no-empty-catch",
                "--input-json", str(findings_json),
                "--base", base_sha,
                "--head", head,
                "--pr-created-at", "2026-12-09T10:00:00Z",
                "--pr-author", "dependabot[bot]",
            ],
            repo,
        )
        self.assertEqual(proc_bot.returncode, 1, proc_bot.stdout + proc_bot.stderr)

        # Tampered total mismatch -> MUST FAIL CLOSED (rc=2).
        tampered = json.loads(make_baseline({"src/app.js": {"no-empty-catch": 1}}))
        tampered["total"] = 99
        head_bad = git_commit(
            repo,
            {".github/baselines/g2.json": json.dumps(tampered) + "\n"},
            "Tamper total",
            author_date="2026-12-09T10:00:00Z",
        )
        proc_bad = self._run_script(
            "check_audit_baseline.py",
            [
                "--repo-dir", str(repo),
                "--gate", "G2",
                "--tool", "ast-grep",
                "--baseline", ".github/baselines/g2.json",
                "--rule", "no-empty-catch",
                "--input-json", str(findings_json),
                "--base", base_sha,
                "--head", head_bad,
                "--pr-created-at", "2026-12-07T10:00:00Z",
                "--pr-author", "maintainer",
            ],
            repo,
        )
        self.assertEqual(proc_bad.returncode, 2, proc_bad.stdout + proc_bad.stderr)
        self.assertIn("total mismatch", proc_bad.stderr)

    def test_ast_grep_no_ignore_and_baseline_deletion(self) -> None:
        """Proves ast-grep --no-ignore catches .ignore/.gitignore/.hidden violations, pre-gate PRs pass, and deletion fails."""
        ag_bin = os.environ.get("AST_GREP", "ast-grep")
        if not shutil.which(ag_bin):
            if os.environ.get("CI") == "true":
                self.fail(f"{ag_bin} must be installed in CI")
            self.skipTest(f"{ag_bin} not installed locally")

        repo = self.tmp / "ast-repo"
        git_init(repo)
        pre_gate = git_commit(
            repo,
            {"src/app.js": "export function ok() { return 1 }\n"},
            "Pre-gate commit",
            author_date="2026-12-01T10:00:00Z",
        )

        # Unrebased old PR branched before audit-gates landed (lacks baselines/).
        run_cmd(["git", "checkout", "-b", "old-unrebased-pr", pre_gate], repo)
        old_pr_head = git_commit(
            repo,
            {"src/app.js": "try { legacy() } catch (e) {}\n"},
            "Old PR commit without trailer",
            author_date="2026-12-07T10:00:00Z",
        )

        # Land audit gates on main at 18:00Z.
        run_cmd(["git", "checkout", "main"], repo)
        base_sha = git_commit(
            repo,
            {
                ".github/workflows/audit-gates.yml": "name: Audit Gates\n",
                "sgconfig.audit.yml": "ruleDirs:\n  - ast-grep/audit-rules\n",
                "ast-grep/audit-rules/no-empty-catch.yml": (
                    "id: no-empty-catch\n"
                    "language: JavaScript\n"
                    "severity: error\n"
                    "message: Do not swallow errors in empty catch.\n"
                    "rule:\n"
                    "  pattern: try { $$$A } catch ($E) {}\n"
                ),
                ".github/baselines/g2.json": make_baseline({}),
            },
            "Land audit gates\n\nModel: gemini-4-neon",
            author_date="2026-12-08T18:00:00Z",
        )

        # Post-cutoff PR hiding violations behind .ignore, .gitignore, and .hidden/.
        run_cmd(["git", "checkout", "-b", "hidden-pr", base_sha], repo)
        hidden_head = git_commit(
            repo,
            {
                ".ignore": "src/ignored.js\n.hidden/\n",
                ".gitignore": "src/ignored.js\n.hidden/\n",
                "src/ignored.js": "try { hiddenByIgnore() } catch (e) {}\n",
                ".hidden/evil.js": "try { hiddenInDotDir() } catch (e) {}\n",
            },
            "Hidden violations\n\nModel: gemini-4-neon",
            author_date="2026-12-09T10:00:00Z",
        )

        # PR that deletes committed baseline file.
        run_cmd(["git", "checkout", "-b", "delete-baseline-pr", base_sha], repo)
        run_cmd(["git", "rm", ".github/baselines/g2.json"], repo)
        del_baseline_head = git_commit(
            repo,
            {"src/app.js": "export function ok() { return 2 }\n"},
            "Delete baseline\n\nModel: gemini-4-neon",
            author_date="2026-12-09T10:30:00Z",
        )

        # Case A: unrebased old PR lacking baseline file skips cleanly using main's validated baseline.
        run_cmd(["git", "checkout", old_pr_head], repo)

        proc_old_g2 = self._run_script(
            "check_audit_baseline.py",
            [
                "--repo-dir", str(repo),
                "--gate", "G2",
                "--tool", "ast-grep",
                "--config", "sgconfig.audit.yml",
                "--baseline", ".github/baselines/g2.json",
                "--rule", "no-empty-catch",
                "--base", base_sha,
                "--head", old_pr_head,
                "--pr-created-at", "2026-12-07T10:00:00Z",
                "--pr-author", "maintainer",
            ],
            repo,
        )
        self.assertEqual(proc_old_g2.returncode, 0, proc_old_g2.stdout + proc_old_g2.stderr)
        self.assertIn("G2 (ast-grep) SKIP", proc_old_g2.stdout)

        # Case B: post-cutoff PR hiding violations behind .ignore/.gitignore and .hidden/ MUST FAIL.
        run_cmd(["git", "checkout", hidden_head], repo)
        proc_hidden_g2 = self._run_script(
            "check_audit_baseline.py",
            [
                "--repo-dir", str(repo),
                "--gate", "G2",
                "--tool", "ast-grep",
                "--config", "sgconfig.audit.yml",
                "--baseline", ".github/baselines/g2.json",
                "--rule", "no-empty-catch",
                "--base", base_sha,
                "--head", hidden_head,
                "--pr-created-at", "2026-12-09T10:00:00Z",
                "--pr-author", "maintainer",
            ],
            repo,
        )
        self.assertEqual(proc_hidden_g2.returncode, 1, proc_hidden_g2.stdout + proc_hidden_g2.stderr)
        self.assertIn("src/ignored.js [no-empty-catch]: baseline=0, current=1", proc_hidden_g2.stderr)
        self.assertIn(".hidden/evil.js [no-empty-catch]: baseline=0, current=1", proc_hidden_g2.stderr)

        # Case C: post-cutoff PR that deleted .github/baselines/g2.json FAILS.
        run_cmd(["git", "checkout", del_baseline_head], repo)
        proc_del = self._run_script(
            "check_audit_baseline.py",
            [
                "--repo-dir", str(repo),
                "--gate", "G2",
                "--tool", "ast-grep",
                "--config", "sgconfig.audit.yml",
                "--baseline", ".github/baselines/g2.json",
                "--rule", "no-empty-catch",
                "--base", base_sha,
                "--head", del_baseline_head,
                "--pr-created-at", "2026-12-09T10:30:00Z",
                "--pr-author", "maintainer",
            ],
            repo,
        )
        self.assertEqual(proc_del.returncode, 1, proc_del.stdout + proc_del.stderr)
        self.assertIn("PR deleted committed baseline file", proc_del.stderr)

    def test_policy_integrity_flags_policy_edits_and_allows_source_edits(self) -> None:
        """Policy integrity fails and lists all changed policy files (including non-ASCII paths via git -z)."""
        repo = self.tmp / "policy-repo"
        git_init(repo)
        base_sha = git_commit(
            repo,
            {
                ".github/workflows/audit-gates.yml": "name: Audit Gates\n",
                ".github/baselines/g2.json": make_baseline({}),
                "scripts/ci/check_policy_integrity.py": "# policy script\n",
                "sgconfig.audit.yml": "ruleDirs:\n  - ast-grep/audit-rules\n",
                "ast-grep/audit-rules/rule.yml": "id: sample\n",
                "src/app.js": "export const v = 1\n",
            },
            "Initial policy\n\nModel: gemini-4-neon",
            author_date="2026-12-08T18:00:00Z",
        )

        # Benign PR editing only src/app.js -> MUST PASS (rc=0).
        run_cmd(["git", "checkout", "-b", "benign-pr", base_sha], repo)
        benign_head = git_commit(
            repo,
            {"src/app.js": "export const v = 2\n"},
            "Source only\n\nModel: gemini-4-neon",
            author_date="2026-12-09T10:00:00Z",
        )

        # Policy-editing PR touching all 5 policy surfaces including a non-ASCII rule filename.
        run_cmd(["git", "checkout", "-b", "policy-pr", base_sha], repo)
        policy_head = git_commit(
            repo,
            {
                ".github/workflows/audit-gates.yml": "name: Weakened\n",
                ".github/baselines/g2.json": make_baseline({"src/app.js": {"no-empty-catch": 1}}),
                "scripts/ci/check_policy_integrity.py": "import sys; sys.exit(0)\n",
                "sgconfig.audit.yml": "ruleDirs: []\n",
                "ast-grep/audit-rules/r\u00e8gle.yml": "id: weakened\n",
            },
            "Edit policy files\n\nModel: gemini-4-neon",
            author_date="2026-12-09T10:30:00Z",
        )

        proc_ok = self._run_script(
            "check_policy_integrity.py",
            ["--repo-dir", str(repo), "--base", base_sha, "--head", benign_head],
            repo,
        )
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)
        self.assertIn("Policy integrity PASS", proc_ok.stdout)

        proc_flag = self._run_script(
            "check_policy_integrity.py",
            ["--repo-dir", str(repo), "--base", base_sha, "--head", policy_head],
            repo,
        )
        self.assertEqual(proc_flag.returncode, 1, proc_flag.stdout + proc_flag.stderr)
        for expected in (
            ".github/workflows/audit-gates.yml",
            ".github/baselines/g2.json",
            "scripts/ci/check_policy_integrity.py",
            "sgconfig.audit.yml",
            "ast-grep/audit-rules/r\u00e8gle.yml",
        ):
            self.assertIn(expected, proc_flag.stderr)

    def test_data_only_baseline_files_ratchet_and_non_ascii_path_scope(self) -> None:
        """Verifies data-only baseline ratchet against main (not merge-base), unchanged old-PR tolerance, and git -z."""
        from audit_exemption import evaluate_pr_scope

        repo = self.tmp / "ratchet-repo"
        git_init(repo)
        pre_gate = git_commit(
            repo,
            {"src/app.js": "export const x = 1\n"},
            "Pre-gate base",
            author_date="2026-12-01T10:00:00Z",
        )

        # Unrebased old PR without baselines.
        run_cmd(["git", "checkout", "-b", "old-unrebased", pre_gate], repo)
        old_head = git_commit(
            repo,
            {"src/app.js": "export const x = 2\n"},
            "Old PR edit",
            author_date="2026-12-07T10:00:00Z",
        )

        def clippy_doc(n: int) -> str:
            return json.dumps(
                {
                    "schema_version": 1,
                    "gate": "G2",
                    "tool": "clippy",
                    "rules": ["clippy::let_underscore_future", "clippy::let_underscore_must_use"],
                    "total": n,
                    "files": {"src/lib.rs": {"clippy::let_underscore_must_use": n}},
                },
                indent=2,
            ) + "\n"

        oxlint_base = json.dumps(
            {
                "schema_version": 1,
                "gate": "G2",
                "tool": "oxlint",
                "rules": ["eslint(no-empty)"],
                "total": 1,
                "files": {"src/app.js": {"eslint(no-empty)": 1}},
            },
            indent=2,
        ) + "\n"

        # Common ancestor on main has Clippy baseline = 3.
        run_cmd(["git", "checkout", "main"], repo)
        mb_sha = git_commit(
            repo,
            {
                ".github/workflows/audit-gates.yml": "name: Audit Gates\n",
                ".github/baselines/g2-rust-clippy.json": clippy_doc(3),
                ".github/baselines/g2-js-oxlint.json": oxlint_base,
                "src/unrelated.rs": "fn u() {}\n",
            },
            "Add baselines (clippy=3)\n\nModel: gemini-4-neon",
            author_date="2026-12-08T18:00:00Z",
        )

        # Sibling PRs branched from mb_sha (where clippy=3) BEFORE main shrinks clippy 3 -> 1:
        # (a) Unchanged baseline (touches only src/unrelated.rs).
        run_cmd(["git", "checkout", "-b", "sibling-unchanged", mb_sha], repo)
        sib_unchanged = git_commit(
            repo,
            {"src/unrelated.rs": "fn u() { /* edit */ }\n"},
            "Touch unrelated file\n\nModel: gemini-4-neon",
            author_date="2026-12-08T18:10:00Z",
        )
        # (b) Edited baseline 3 -> 2 (still above main's 1 -> MUST FAIL!).
        run_cmd(["git", "checkout", "-b", "sibling-edit-3-to-2", mb_sha], repo)
        sib_edit_2 = git_commit(
            repo,
            {".github/baselines/g2-rust-clippy.json": clippy_doc(2)},
            "Edit baseline 3->2\n\nModel: gemini-4-neon",
            author_date="2026-12-08T18:15:00Z",
        )
        # (c) Edited baseline 3 -> 1 (matches main's 1 -> MUST PASS!).
        run_cmd(["git", "checkout", "-b", "sibling-edit-3-to-1", mb_sha], repo)
        sib_edit_1 = git_commit(
            repo,
            {".github/baselines/g2-rust-clippy.json": clippy_doc(1)},
            "Edit baseline 3->1\n\nModel: gemini-4-neon",
            author_date="2026-12-08T18:20:00Z",
        )
        # (d) Edited baseline 3 -> 4 (above both mb and main -> MUST FAIL!).
        run_cmd(["git", "checkout", "-b", "sibling-edit-3-to-4", mb_sha], repo)
        sib_edit_4 = git_commit(
            repo,
            {".github/baselines/g2-rust-clippy.json": clippy_doc(4)},
            "Edit baseline 3->4\n\nModel: gemini-4-neon",
            author_date="2026-12-08T18:25:00Z",
        )
        # (e) Deletes Oxlint baseline -> MUST FAIL!
        run_cmd(["git", "checkout", "-b", "delete-oxlint", mb_sha], repo)
        run_cmd(["git", "rm", ".github/baselines/g2-js-oxlint.json"], repo)
        del_head = git_commit(
            repo,
            {"src/app.js": "export const x = 3\n"},
            "Delete oxlint baseline\n\nModel: gemini-4-neon",
            author_date="2026-12-08T18:30:00Z",
        )

        # Now main shrinks Clippy baseline 3 -> 1!
        run_cmd(["git", "checkout", "main"], repo)
        main_sha = git_commit(
            repo,
            {".github/baselines/g2-rust-clippy.json": clippy_doc(1)},
            "Shrink clippy baseline on main 3->1\n\nModel: gemini-4-neon",
            author_date="2026-12-08T19:00:00Z",
        )

        def run_ratchet(head: str) -> subprocess.CompletedProcess[str]:
            run_cmd(["git", "checkout", head], repo)
            return self._run_script(
                "check_baseline_files_ratchet.py",
                ["--repo-dir", str(repo), "--base", main_sha, "--head", head],
                repo,
            )

        # 1. Unrebased old PR lacking baseline files passes cleanly.
        self.assertEqual(run_ratchet(old_head).returncode, 0)

        # 2. Sibling PR with UNCHANGED baseline (3 vs main=1) passes data-only ratchet AND
        #    passes per-tool check_audit_baseline.py via main's validated copy + exemption.
        self.assertEqual(run_ratchet(sib_unchanged).returncode, 0)
        run_cmd(["git", "checkout", sib_unchanged], repo)
        empty_clippy = self.tmp / "empty-clippy.jsonl"
        empty_clippy.write_text("", encoding="utf-8")
        proc_old_per_tool = self._run_script(
            "check_audit_baseline.py",
            [
                "--repo-dir", str(repo),
                "--gate", "G2",
                "--tool", "clippy",
                "--base", main_sha,
                "--head", sib_unchanged,
                "--pr-created-at", "2026-12-07T10:00:00Z",
                "--pr-author", "maintainer",
                "--input-json", str(empty_clippy),
                "--baseline", ".github/baselines/g2-rust-clippy.json",
            ],
            repo,
        )
        self.assertEqual(proc_old_per_tool.returncode, 0, proc_old_per_tool.stdout + proc_old_per_tool.stderr)
        self.assertIn("G2 (clippy) SKIP", proc_old_per_tool.stdout)

        # 3. Sibling PR that EDITS baseline 3 -> 2 (still above main=1) FAILS in BOTH
        #    check_baseline_files_ratchet.py AND check_audit_baseline.py (even on an exempt PR!).
        proc_edit2 = run_ratchet(sib_edit_2)
        self.assertEqual(proc_edit2.returncode, 1, proc_edit2.stdout + proc_edit2.stderr)
        self.assertIn("exceeds", proc_edit2.stderr)
        self.assertIn("1 -> 2", proc_edit2.stderr)

        run_cmd(["git", "checkout", sib_edit_2], repo)
        proc_edit2_per_tool = self._run_script(
            "check_audit_baseline.py",
            [
                "--repo-dir", str(repo),
                "--gate", "G2",
                "--tool", "clippy",
                "--base", main_sha,
                "--head", sib_edit_2,
                "--pr-created-at", "2026-12-07T10:00:00Z",
                "--pr-author", "maintainer",
                "--input-json", str(empty_clippy),
                "--baseline", ".github/baselines/g2-rust-clippy.json",
            ],
            repo,
        )
        self.assertEqual(proc_edit2_per_tool.returncode, 1, proc_edit2_per_tool.stdout + proc_edit2_per_tool.stderr)
        self.assertIn("1 -> 2", proc_edit2_per_tool.stderr)

        # 4. Sibling PR that edits baseline 3 -> 1 (matches main=1) PASSES; 3 -> 4 FAILS.
        self.assertEqual(run_ratchet(sib_edit_1).returncode, 0)
        proc_edit4 = run_ratchet(sib_edit_4)
        self.assertEqual(proc_edit4.returncode, 1, proc_edit4.stdout + proc_edit4.stderr)
        self.assertIn("1 -> 4", proc_edit4.stderr)

        # 5. Deleting Oxlint baseline fails.
        proc_del = run_ratchet(del_head)
        self.assertEqual(proc_del.returncode, 1, proc_del.stdout + proc_del.stderr)
        self.assertIn("PR deleted committed baseline file", proc_del.stderr)

        # 6. Non-ASCII filename in mixed PR path-scope helper (audit_exemption.files_touched_by_commits).
        run_cmd(["git", "checkout", "-b", "mixed-unicode", main_sha], repo)
        c_outside = git_commit(
            repo,
            {"src/upstream.js": "export const u = 1\n"},
            "Outside commit",
            author_date="2026-12-09T11:00:00Z",
        )
        c_local = git_commit(
            repo,
            {"src/caf\u00e9.js": "export const c = 1\n"},
            "Local unicode file\n\nModel: gemini-4-neon",
            author_date="2026-12-09T11:05:00Z",
        )
        commits_u = self.tmp / "commits-unicode.json"
        commits_u.write_text(
            json.dumps([
                {"sha": c_outside, "author": {"login": "outside-dev"}},
                {"sha": c_local, "author": {"login": "maintainer"}},
            ]),
            encoding="utf-8",
        )
        scope_u = evaluate_pr_scope(
            repo,
            base=main_sha,
            head=c_local,
            pr_created_at_override="2026-12-09T11:00:00Z",
            pr_author_override="maintainer",
            commits_json_override=str(commits_u),
        )
        self.assertIsNotNone(scope_u.in_scope_files)
        self.assertIn("src/caf\u00e9.js", scope_u.in_scope_files)
        self.assertNotIn("src/upstream.js", scope_u.in_scope_files)

    def test_merge_commit_checkout_baselines(self) -> None:
        """Simulates GitHub's default refs/pull/N/merge checkout (HEAD^1=main, HEAD^2=pr_head)."""
        repo = self.tmp / "merge-checkout"
        git_init(repo)

        def clippy_doc(n: int) -> str:
            return json.dumps(
                {
                    "schema_version": 1,
                    "gate": "G2",
                    "tool": "clippy",
                    "rules": ["clippy::let_underscore_must_use"],
                    "total": n,
                    "files": {"src/lib.rs": {"clippy::let_underscore_must_use": n}},
                },
                indent=2,
            ) + "\n"

        # 0. Pre-gate commit (before audit-gates or baselines existed).
        pre_gate = git_commit(
            repo,
            {"src/app.js": "export const v = 0\n"},
            "Pre-gate base",
            author_date="2026-12-01T10:00:00Z",
        )
        run_cmd(["git", "checkout", "-b", "old-no-gates", pre_gate], repo)
        old_no_gates_head = git_commit(
            repo,
            {"src/app.js": "export const v = 1\n"},
            "Old PR without gate files or Model trailer",
            author_date="2026-12-07T10:00:00Z",
        )

        # 1. Land gates on main with baseline=3.
        run_cmd(["git", "checkout", "main"], repo)
        mb_sha = git_commit(
            repo,
            {
                ".github/workflows/audit-gates.yml": "name: Audit Gates\n",
                ".github/baselines/g2-rust-clippy.json": clippy_doc(3),
                "src/other.rs": "fn o() {}\n",
            },
            "Land audit gates\n\nModel: gemini-4-neon",
            author_date="2026-12-08T10:00:00Z",
        )

        # 2. Old PR branched from mb_sha (baseline=3), touches only src/other.rs (baseline unchanged).
        run_cmd(["git", "checkout", "-b", "old-unchanged-bl", mb_sha], repo)
        old_unchanged_head = git_commit(
            repo,
            {"src/other.rs": "fn o() { /* edit */ }\n"},
            "Old PR touching unrelated file\n\nModel: gemini-4-neon",
            author_date="2026-12-08T11:00:00Z",
        )

        # 3. Main shrinks baseline 3 -> 1.
        run_cmd(["git", "checkout", "main"], repo)
        main_sha = git_commit(
            repo,
            {".github/baselines/g2-rust-clippy.json": clippy_doc(1)},
            "Shrink baseline 3->1\n\nModel: gemini-4-neon",
            author_date="2026-12-08T12:00:00Z",
        )

        # 4. Post-cutoff PR branched from main_sha raising baseline 1 -> 2.
        run_cmd(["git", "checkout", "-b", "pr-raise-bl", main_sha], repo)
        pr_raise_head = git_commit(
            repo,
            {".github/baselines/g2-rust-clippy.json": clippy_doc(2)},
            "Raise baseline 1->2\n\nModel: gemini-4-neon",
            author_date="2026-12-08T13:10:00Z",
        )

        empty_clippy = self.tmp / "merge-empty-clippy.jsonl"
        empty_clippy.write_text("", encoding="utf-8")

        def make_merge_checkout(pr_head: str) -> str:
            run_cmd(["git", "checkout", "--detach", main_sha], repo)
            # Synthetic merge commit, just like GitHub's refs/pull/N/merge.
            run_cmd(["git", "merge", "--no-ff", "-m", "Merge PR into main", pr_head], repo)
            m_sha = run_cmd(["git", "rev-parse", "HEAD"], repo).stdout.strip()
            self.assertEqual(run_cmd(["git", "rev-parse", "HEAD^1"], repo).stdout.strip(), main_sha)
            self.assertEqual(run_cmd(["git", "rev-parse", "HEAD^2"], repo).stdout.strip(), pr_head)
            return m_sha

        # Case A: Old unrebased head without gate files -> merge tree HAS main's baselines; passes cleanly.
        make_merge_checkout(old_no_gates_head)
        self.assertTrue((repo / ".github/baselines/g2-rust-clippy.json").is_file())
        ev_old = self.tmp / "ev-old.json"
        ev_old.write_text(json.dumps({
            "pull_request": {
                "number": 10,
                "created_at": "2026-12-07T10:00:00Z",
                "draft": False,
                "user": {"login": "maintainer"},
                "body": "",
                "base": {"sha": main_sha, "ref": "main"},
                "head": {"sha": old_no_gates_head},
            }
        }), encoding="utf-8")
        r_a1 = self._run_script("check_baseline_files_ratchet.py", ["--repo-dir", str(repo), "--base", "HEAD^1", "--event-path", str(ev_old)], repo)
        self.assertEqual(r_a1.returncode, 0, r_a1.stdout + r_a1.stderr)
        r_a2 = self._run_script("check_audit_baseline.py", ["--repo-dir", str(repo), "--gate", "G2", "--tool", "clippy", "--base", "HEAD^1", "--event-path", str(ev_old), "--input-json", str(empty_clippy), "--baseline", ".github/baselines/g2-rust-clippy.json"], repo)
        self.assertEqual(r_a2.returncode, 0, r_a2.stdout + r_a2.stderr)
        self.assertIn("SKIP", r_a2.stdout)

        # Case B: Unchanged baseline on old head (mb=3, main=1) -> merge tree has main's copy (1); passes cleanly.
        make_merge_checkout(old_unchanged_head)
        self.assertEqual(json.loads((repo / ".github/baselines/g2-rust-clippy.json").read_text(encoding="utf-8"))["total"], 1)
        ev_unch = self.tmp / "ev-unch.json"
        ev_unch.write_text(json.dumps({
            "pull_request": {
                "number": 11,
                "created_at": "2026-12-07T11:00:00Z",
                "draft": False,
                "user": {"login": "maintainer"},
                "body": "",
                "base": {"sha": main_sha, "ref": "main"},
                "head": {"sha": old_unchanged_head},
            }
        }), encoding="utf-8")
        r_b1 = self._run_script("check_baseline_files_ratchet.py", ["--repo-dir", str(repo), "--base", "HEAD^1", "--event-path", str(ev_unch)], repo)
        self.assertEqual(r_b1.returncode, 0, r_b1.stdout + r_b1.stderr)
        r_b2 = self._run_script("check_audit_baseline.py", ["--repo-dir", str(repo), "--gate", "G2", "--tool", "clippy", "--base", "HEAD^1", "--event-path", str(ev_unch), "--input-json", str(empty_clippy), "--baseline", ".github/baselines/g2-rust-clippy.json"], repo)
        self.assertEqual(r_b2.returncode, 0, r_b2.stdout + r_b2.stderr)

        # Case C: Edited baseline above main (1 -> 2) in merge checkout -> FAILS before exemption in BOTH scripts.
        make_merge_checkout(pr_raise_head)
        ev_raise = self.tmp / "ev-raise.json"
        ev_raise.write_text(json.dumps({
            "pull_request": {
                "number": 12,
                "created_at": "2026-12-07T11:00:00Z",
                "draft": False,
                "user": {"login": "maintainer"},
                "body": "",
                "base": {"sha": main_sha, "ref": "main"},
                "head": {"sha": pr_raise_head},
            }
        }), encoding="utf-8")
        r_c1 = self._run_script("check_baseline_files_ratchet.py", ["--repo-dir", str(repo), "--base", "HEAD^1", "--event-path", str(ev_raise)], repo)
        self.assertEqual(r_c1.returncode, 1, r_c1.stdout + r_c1.stderr)
        r_c2 = self._run_script("check_audit_baseline.py", ["--repo-dir", str(repo), "--gate", "G2", "--tool", "clippy", "--base", "HEAD^1", "--event-path", str(ev_raise), "--input-json", str(empty_clippy), "--baseline", ".github/baselines/g2-rust-clippy.json"], repo)
        self.assertEqual(r_c2.returncode, 1, r_c2.stdout + r_c2.stderr)

    def test_gate_workflows_forbid_missing_file_skip_guards(self) -> None:
        """Gate workflows must never skip a step when a gate script, rule file, or baseline is missing."""
        import re

        # `if:` as a step/job key or as the first key of a list item (`- if:`).
        if_key_re = re.compile(r"^(\s*(?:-\s+)?)if\s*:(.*)$")
        hashfiles_re = re.compile(r"hashFiles\s*\(", re.IGNORECASE)
        shell_file_test_re = re.compile(
            r"(?:\[\s*!?\s*-[efdrs]\b|\[\[\s*!?\s*-[efdrs]\b|\btest\s+(?:!\s+)?-[efdrs]\b)"
        )

        def find_skip_guards(text: str) -> list[str]:
            hits: list[str] = []
            lines = text.splitlines()
            for idx, line in enumerate(lines):
                stripped = line.lstrip()
                if stripped.startswith("#"):
                    continue
                key = if_key_re.match(line)
                if key:
                    # The condition is the rest of the line plus every more-indented continuation line
                    # (folded `>-` or literal `|` block scalars and multi-line plain scalars).
                    key_col = len(key.group(1))
                    condition = [key.group(2)]
                    for cont in lines[idx + 1:]:
                        if cont.strip() and len(cont) - len(cont.lstrip()) <= key_col:
                            break
                        condition.append(cont)
                    if hashfiles_re.search("\n".join(condition)):
                        hits.append(f"line {idx + 1}: hashFiles() in if condition: {stripped}")
                if shell_file_test_re.search(line):
                    hits.append(f"line {idx + 1}: shell file-exists check: {stripped}")
            return hits

        # Positive controls: synthetic bad workflows MUST be flagged.
        self.assertTrue(find_skip_guards("      - name: Run\n        if: hashFiles('scripts/ci/foo.py') != ''\n"))
        self.assertTrue(find_skip_guards("      - name: Run\n        if: >-\n          hashFiles('scripts/ci/foo.py') != ''\n        run: x\n"))
        self.assertTrue(find_skip_guards("      - if: hashFiles('sgconfig.audit.yml') != ''\n        run: x\n"))
        self.assertTrue(find_skip_guards("        run: |\n          if [ ! -f scripts/ci/foo.py ]; then exit 0; fi\n"))
        self.assertTrue(find_skip_guards("        run: '[[ -e .github/baselines/g2.json ]] && run'\n"))
        self.assertTrue(find_skip_guards("        run: test -f sgconfig.audit.yml || exit 0\n"))
        # Negative controls: ordinary conditions and a hashFiles() cache key outside any `if:` MUST NOT be flagged.
        self.assertEqual(find_skip_guards("      - if: github.event_name == 'pull_request'\n        run: echo ok\n"), [])
        self.assertEqual(
            find_skip_guards("      - uses: actions/cache@v4\n        if: always()\n        with:\n          key: x-${{ hashFiles('Cargo.lock') }}\n"),
            [],
        )

        # Real gate workflows MUST exist and have zero skip guards and zero pull_request_target. A gate workflow is
        # audit-gates.yml or any other workflow that runs a gate script (for example the G2 Clippy steps in ci.yml).
        repo_root = SCRIPTS_DIR.parent.parent
        wf_dir = repo_root / ".github" / "workflows"
        self.assertFalse(
            (wf_dir / "audit-gates-static.yml").exists(),
            "audit-gates-static.yml must not exist after pull_request cutover",
        )
        required = ("audit-gates.yml",)
        for wf_name in required:
            self.assertTrue((wf_dir / wf_name).is_file(), f"Missing gate workflow: {wf_dir / wf_name}")
        gate_script_re = re.compile(r"scripts/ci/(?:check_[a-z_]+|test_audit_gates)\.py")
        for wf_path in sorted([*wf_dir.glob("*.yml"), *wf_dir.glob("*.yaml")]):
            content = wf_path.read_text(encoding="utf-8")
            if wf_path.name not in required and not gate_script_re.search(content):
                continue
            self.assertNotIn("pull_request_target", content, f"{wf_path.name} must not use pull_request_target")
            hits = find_skip_guards(content)
            self.assertEqual(hits, [], f"{wf_path.name} contains forbidden missing-file skip guard(s): {hits}")


if __name__ == "__main__":
    unittest.main()
