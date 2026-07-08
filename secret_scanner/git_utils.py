"""
git_utils.py
Everything related to Git: cloning a remote GitHub repo, scanning the
currently staged diff (for the pre-commit hook), scanning full commit
history, and installing the hook into a repo's .git/hooks directory.
"""

import os
import shutil
import subprocess
import tempfile
from typing import List, Optional

from .scanner import scan_text, Finding

HOOK_SCRIPT_NAME = "pre-commit"


def run_git(args: List[str], cwd: Optional[str] = None) -> str:
    result = subprocess.run(
        ["git"] + args,
        cwd=cwd,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def clone_repo(url: str, dest_dir: Optional[str] = None) -> str:
    """Clone a GitHub (or any git) repo to a temp directory and return its path."""
    if dest_dir is None:
        dest_dir = tempfile.mkdtemp(prefix="secret_scan_")
    subprocess.run(
        ["git", "clone", "--depth", "1", url, dest_dir],
        check=True,
        capture_output=True,
        text=True,
    )
    return dest_dir


def scan_staged_diff(repo_path: str = ".", use_entropy: bool = True) -> List[Finding]:
    """
    Scan only the lines about to be committed (git diff --cached), which is
    what the pre-commit hook uses. This keeps commit-time scans fast and
    focused only on *new* changes.
    """
    diff_output = run_git(["diff", "--cached", "--unified=0", "--no-color"], cwd=repo_path)

    findings: List[Finding] = []
    current_file = None
    added_lines_buffer = []
    current_new_lineno = 0

    def flush():
        nonlocal added_lines_buffer
        if current_file and added_lines_buffer:
            content = "\n".join(text for _, text in added_lines_buffer)
            file_findings = scan_text(content, current_file, use_entropy=use_entropy)
            # Remap line numbers back to actual new-file line numbers
            offset_map = {i: ln for i, (ln, _) in enumerate(added_lines_buffer, start=1)}
            for f in file_findings:
                f.line_number = offset_map.get(f.line_number, f.line_number)
            findings.extend(file_findings)
        added_lines_buffer = []

    for line in diff_output.splitlines():
        if line.startswith("+++ b/"):
            flush()
            current_file = line[6:]
        elif line.startswith("@@"):
            # @@ -a,b +c,d @@  -> c is the starting line number in new file
            try:
                plus_part = line.split("+")[1].split(" ")[0]
                current_new_lineno = int(plus_part.split(",")[0])
            except (IndexError, ValueError):
                current_new_lineno = 0
        elif line.startswith("+") and not line.startswith("+++"):
            added_lines_buffer.append((current_new_lineno, line[1:]))
            current_new_lineno += 1

    flush()
    return findings


def scan_commit_history(repo_path: str = ".", max_commits: int = 200,
                         use_entropy: bool = True) -> List[Finding]:
    """
    Scan the diffs introduced by each commit in history (bounded by
    max_commits) so secrets that were committed and later removed are still
    caught.
    """
    log_output = run_git(["log", f"-{max_commits}", "--pretty=format:%H"], cwd=repo_path)
    commit_hashes = [c for c in log_output.splitlines() if c.strip()]

    findings: List[Finding] = []
    for commit_hash in commit_hashes:
        try:
            diff = run_git(["show", "--unified=0", "--no-color", commit_hash], cwd=repo_path)
        except RuntimeError:
            continue

        current_file = None
        added_lines_buffer = []
        current_new_lineno = 0

        def flush(cf, buf):
            if cf and buf:
                content = "\n".join(text for _, text in buf)
                file_findings = scan_text(content, cf, use_entropy=use_entropy)
                offset_map = {i: ln for i, (ln, _) in enumerate(buf, start=1)}
                for f in file_findings:
                    f.line_number = offset_map.get(f.line_number, f.line_number)
                    f.commit = commit_hash[:8]
                return file_findings
            return []

        for line in diff.splitlines():
            if line.startswith("+++ b/"):
                findings.extend(flush(current_file, added_lines_buffer))
                added_lines_buffer = []
                current_file = line[6:]
            elif line.startswith("@@"):
                try:
                    plus_part = line.split("+")[1].split(" ")[0]
                    current_new_lineno = int(plus_part.split(",")[0])
                except (IndexError, ValueError):
                    current_new_lineno = 0
            elif line.startswith("+") and not line.startswith("+++"):
                added_lines_buffer.append((current_new_lineno, line[1:]))
                current_new_lineno += 1

        findings.extend(flush(current_file, added_lines_buffer))

    return findings


def install_pre_commit_hook(repo_path: str = ".") -> str:
    """
    Install the secret-scanner as a git pre-commit hook in the target repo.
    Returns the path to the installed hook.
    """
    git_dir = run_git(["rev-parse", "--git-dir"], cwd=repo_path).strip()
    hooks_dir = os.path.join(repo_path, git_dir, "hooks")
    os.makedirs(hooks_dir, exist_ok=True)

    src_hook = os.path.join(os.path.dirname(__file__), "..", "hooks", HOOK_SCRIPT_NAME)
    dest_hook = os.path.join(hooks_dir, HOOK_SCRIPT_NAME)

    shutil.copyfile(src_hook, dest_hook)
    os.chmod(dest_hook, 0o755)
    return dest_hook
