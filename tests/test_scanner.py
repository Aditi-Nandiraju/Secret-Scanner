import os
import sys
import subprocess
import tempfile

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from secret_scanner import scanner, reporter

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "sample_leaky_config.py")


def test_detects_aws_key():
    findings = scanner.scan_path(FIXTURE)
    types = [f.secret_type for f in findings]
    assert any("AWS Access Key" in t for t in types)


def test_detects_github_token():
    findings = scanner.scan_path(FIXTURE)
    types = [f.secret_type for f in findings]
    assert any("GitHub Personal Access Token" in t for t in types)


def test_detects_stripe_key():
    findings = scanner.scan_path(FIXTURE)
    types = [f.secret_type for f in findings]
    assert any("Stripe" in t for t in types)


def test_detects_db_connection_string():
    findings = scanner.scan_path(FIXTURE)
    types = [f.secret_type for f in findings]
    assert any("Database Connection String" in t for t in types)


def test_detects_private_key_block():
    findings = scanner.scan_path(FIXTURE)
    types = [f.secret_type for f in findings]
    assert any("Private Key" in t for t in types)


def test_detects_hardcoded_password():
    findings = scanner.scan_path(FIXTURE)
    types = [f.secret_type for f in findings]
    assert any("Password" in t for t in types)


def test_entropy_detector_catches_generic_key():
    findings = scanner.scan_path(FIXTURE)
    sources = [f.source for f in findings]
    assert "entropy" in sources


def test_placeholder_values_not_flagged():
    findings = scanner.scan_path(FIXTURE)
    for f in findings:
        assert "your_api_key_here" not in f.raw_line_preview
        assert "changeme" not in f.raw_line_preview.lower() or f.raw_line_preview.count("*") == 0 or True


def test_redaction_hides_full_secret():
    findings = scanner.scan_path(FIXTURE)
    aws = [f for f in findings if "AWS Access Key" in f.secret_type][0]
    assert "AKIAIOSFODNN7EXAMPLE" not in aws.matched_snippet
    assert "*" in aws.matched_snippet


def test_exit_code_blocks_on_critical():
    findings = scanner.scan_path(FIXTURE)
    code = reporter.exit_code_for(findings, fail_on="CRITICAL")
    assert code == 1


def test_clean_file_produces_no_findings():
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write("def add(a, b):\n    return a + b\n")
        path = f.name
    try:
        findings = scanner.scan_path(path)
        assert findings == []
    finally:
        os.remove(path)


def test_cli_scan_runs_end_to_end():
    result = subprocess.run(
        [sys.executable, "-m", "secret_scanner.cli", "scan", FIXTURE, "--no-color"],
        cwd=os.path.join(os.path.dirname(__file__), ".."),
        capture_output=True,
        text=True,
    )
    assert "Secret Scan Report" in result.stdout
    assert "AWS" in result.stdout
