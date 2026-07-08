"""
cli.py
Command-line interface for the secret scanner.

Usage examples:
    secret-scan scan ./my-project
    secret-scan scan ./my-project --json report.json
    secret-scan scan-repo https://github.com/org/repo.git
    secret-scan scan-history --max-commits 500
    secret-scan scan-staged                # used internally by the pre-commit hook
    secret-scan install-hook               # installs the pre-commit hook into current repo
"""

import argparse
import sys
import os
import shutil

from . import scanner, reporter, git_utils


def cmd_scan(args):
    findings = scanner.scan_path(
        args.path,
        exclude_globs=args.exclude or [],
        use_entropy=not args.no_entropy,
    )
    _emit(findings, args)


def cmd_scan_repo(args):
    repo_dir = git_utils.clone_repo(args.url)
    try:
        findings = scanner.scan_path(repo_dir, use_entropy=not args.no_entropy)
        if args.history:
            findings += git_utils.scan_commit_history(
                repo_dir, max_commits=args.max_commits, use_entropy=not args.no_entropy
            )
        _emit(findings, args)
    finally:
        if not args.keep_clone:
            shutil.rmtree(repo_dir, ignore_errors=True)


def cmd_scan_history(args):
    findings = git_utils.scan_commit_history(
        args.path, max_commits=args.max_commits, use_entropy=not args.no_entropy
    )
    _emit(findings, args)


def cmd_scan_staged(args):
    """Used by the pre-commit hook: scans only what's about to be committed."""
    findings = git_utils.scan_staged_diff(args.path, use_entropy=not args.no_entropy)
    print(reporter.to_console(findings))
    code = reporter.exit_code_for(findings, fail_on=args.fail_on)
    if code != 0:
        print(f"\n🚫 Commit blocked: potential secret(s) at or above '{args.fail_on}' severity found.")
        print("   Fix the issue, or bypass with `git commit --no-verify` (not recommended).\n")
    sys.exit(code)


def cmd_install_hook(args):
    dest = git_utils.install_pre_commit_hook(args.path)
    print(f"✅ Installed pre-commit secret-scan hook at: {dest}")


def _emit(findings, args):
    if args.json:
        output = reporter.to_json(findings)
        if args.json != "-":
            with open(args.json, "w") as f:
                f.write(output)
            print(f"Wrote JSON report to {args.json}")
        else:
            print(output)
    else:
        print(reporter.to_console(findings, use_color=not args.no_color))

    if args.fail_on:
        sys.exit(reporter.exit_code_for(findings, fail_on=args.fail_on))


def build_parser():
    parser = argparse.ArgumentParser(prog="secret-scan", description="Scan files or repos for exposed secrets.")
    sub = parser.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", nargs="?", const="-", help="Output JSON (to stdout or a file path).")
    common.add_argument("--no-color", action="store_true", help="Disable colored console output.")
    common.add_argument("--no-entropy", action="store_true", help="Disable high-entropy generic secret detection.")
    common.add_argument("--fail-on", default=None, choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                         help="Exit with code 1 if a finding at/above this severity is found.")

    p_scan = sub.add_parser("scan", parents=[common], help="Scan a local file or directory.")
    p_scan.add_argument("path", help="File or directory to scan.")
    p_scan.add_argument("--exclude", action="append", help="Glob pattern(s) to exclude.")
    p_scan.set_defaults(func=cmd_scan)

    p_repo = sub.add_parser("scan-repo", parents=[common], help="Clone and scan a remote GitHub repository.")
    p_repo.add_argument("url", help="Repository URL, e.g. https://github.com/org/repo.git")
    p_repo.add_argument("--history", action="store_true", help="Also scan full commit history.")
    p_repo.add_argument("--max-commits", type=int, default=200)
    p_repo.add_argument("--keep-clone", action="store_true", help="Don't delete the temp clone afterwards.")
    p_repo.set_defaults(func=cmd_scan_repo)

    p_hist = sub.add_parser("scan-history", parents=[common], help="Scan git commit history of a local repo.")
    p_hist.add_argument("path", nargs="?", default=".", help="Path to local git repo (default: current dir).")
    p_hist.add_argument("--max-commits", type=int, default=200)
    p_hist.set_defaults(func=cmd_scan_history)

    p_staged = sub.add_parser("scan-staged", help="Scan the currently staged diff (used by pre-commit hook).")
    p_staged.add_argument("path", nargs="?", default=".", help="Path to local git repo (default: current dir).")
    p_staged.add_argument("--no-entropy", action="store_true")
    p_staged.add_argument("--fail-on", default="HIGH", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"])
    p_staged.set_defaults(func=cmd_scan_staged)

    p_hook = sub.add_parser("install-hook", help="Install the scanner as this repo's git pre-commit hook.")
    p_hook.add_argument("path", nargs="?", default=".", help="Path to local git repo (default: current dir).")
    p_hook.set_defaults(func=cmd_install_hook)

    return parser


def main():
    # Reports contain emoji (🔎, 🚫, ✅); force UTF-8 on stdout/stderr so
    # this doesn't crash on Windows consoles/pipes that default to cp1252.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")

    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
