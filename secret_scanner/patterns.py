"""
patterns.py
Regex signatures for well-known secret / credential formats.

Each entry: (name, compiled_regex, severity)
Severity is one of: CRITICAL, HIGH, MEDIUM, LOW
"""

import re

# (name, pattern, severity)
_RAW_PATTERNS = [
    # --- Cloud provider keys ---
    ("AWS Access Key ID", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b", "CRITICAL"),
    ("AWS Secret Access Key", r"(?i)aws(.{0,20})?(secret|access).{0,20}?[:=]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?", "CRITICAL"),
    ("GCP API Key", r"\bAIza[0-9A-Za-z\-_]{35}\b", "CRITICAL"),
    ("GCP Service Account", r'"type"\s*:\s*"service_account"', "CRITICAL"),
    ("Azure Storage Key", r"(?i)accountkey\s*=\s*[A-Za-z0-9+/=]{88}", "CRITICAL"),

    # --- Source control / CI tokens ---
    ("GitHub Personal Access Token", r"\bghp_[A-Za-z0-9]{36}\b", "CRITICAL"),
    ("GitHub OAuth Token", r"\bgho_[A-Za-z0-9]{36}\b", "CRITICAL"),
    ("GitHub App Token", r"\b(ghu|ghs)_[A-Za-z0-9]{36}\b", "CRITICAL"),
    ("GitHub Refresh Token", r"\bghr_[A-Za-z0-9]{36}\b", "CRITICAL"),
    ("GitHub Fine-grained PAT", r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b", "CRITICAL"),
    ("GitLab Personal Access Token", r"\bglpat-[A-Za-z0-9\-_]{20}\b", "CRITICAL"),
    ("Slack Token", r"\bxox[baprs]-[0-9A-Za-z\-]{10,72}\b", "HIGH"),
    ("Slack Webhook URL", r"https://hooks\.slack\.com/services/T[0-9A-Za-z]+/B[0-9A-Za-z]+/[0-9A-Za-z]+", "HIGH"),

    # --- Payment providers ---
    ("Stripe Live Secret Key", r"\bsk_live_[0-9a-zA-Z]{24,}\b", "CRITICAL"),
    ("Stripe Restricted Key", r"\brk_live_[0-9a-zA-Z]{24,}\b", "CRITICAL"),
    ("Square OAuth Token", r"\bsq0(atp|csp)-[0-9A-Za-z\-_]{22,43}\b", "HIGH"),
    ("PayPal Braintree Token", r"\baccess_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}\b", "CRITICAL"),

    # --- Messaging / infra services ---
    ("Twilio API Key", r"\bSK[0-9a-fA-F]{32}\b", "HIGH"),
    ("SendGrid API Key", r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b", "CRITICAL"),
    ("Mailgun API Key", r"\bkey-[0-9a-zA-Z]{32}\b", "HIGH"),
    ("Twitter Bearer Token", r"\bAAAAAAAAAAAAAAAAAAAAA[A-Za-z0-9%]{35,44}\b", "HIGH"),
    ("npm Access Token", r"\bnpm_[A-Za-z0-9]{36}\b", "HIGH"),
    ("Heroku API Key", r"(?i)heroku(.{0,20})?[:=]\s*['\"]?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}['\"]?", "HIGH"),

    # --- Generic credential shapes ---
    ("Private Key Block", r"-----BEGIN (RSA|DSA|EC|OPENSSH|PGP) PRIVATE KEY-----", "CRITICAL"),
    ("Generic Bearer/Auth Token", r"(?i)(authorization|bearer)\s*[:=]\s*['\"]?[A-Za-z0-9\-_.]{20,}['\"]?", "MEDIUM"),
    ("JWT Token", r"\bey[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b", "MEDIUM"),
    ("Generic API Key Assignment", r"(?i)\b(api[_-]?key|apikey|secret[_-]?key|client[_-]?secret)\b\s*[:=]\s*['\"]([A-Za-z0-9_\-]{16,64})['\"]", "MEDIUM"),
    ("Hardcoded Password Assignment", r"(?i)\b(password|passwd|pwd)\b\s*[:=]\s*['\"]([^'\"\s]{6,64})['\"]", "MEDIUM"),
    ("Database Connection String", r"(?i)\b(postgres|postgresql|mysql|mongodb(\+srv)?|redis)://[^\s'\"]+:[^\s'\"@]+@[^\s'\"]+", "HIGH"),
    ("Generic Secret Assignment", r"(?i)\bsecret\b\s*[:=]\s*['\"]([A-Za-z0-9_\-/+=]{12,64})['\"]", "MEDIUM"),
]

COMPILED_PATTERNS = [(name, re.compile(pattern), severity) for name, pattern, severity in _RAW_PATTERNS]

# Substrings that, if found in the matched line, usually mean it's a placeholder/example, not a real secret.
ALLOWLIST_HINTS = [
    "example", "placeholder", "your_", "your-", "xxxx", "changeme", "change_me",
    "dummy", "sample", "insert_", "insert-", "<your", "{{", "${", "fake",
    "test_key_not_real", "0000000000", "1111111111", "REDACTED",
]
