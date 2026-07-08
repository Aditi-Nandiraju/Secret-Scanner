# 🔎 Secret Scanner

A security tool that scans files, directories, and GitHub repositories to
detect accidentally exposed sensitive information — API keys, passwords,
tokens, private keys, and other credentials — **before** it gets shipped.

It can also install itself as a Git `pre-commit` hook, so every commit is
scanned automatically and blocked if it introduces a secret.

## Features

- **Pattern-based detection** for 25+ known credential formats: AWS keys,
  GitHub/GitLab tokens, Stripe/Square/PayPal keys, Slack tokens & webhooks,
  Twilio/SendGrid/Mailgun keys, private key blocks, JWTs, database connection
  strings, and more.
- **Entropy-based detection** to catch generic/unknown secrets that don't
  match a known vendor format (high-randomness strings assigned to
  suspiciously-named variables like `token`, `secret`, `apiKey`, etc.).
- **Allowlisting** for common placeholder patterns (`your_api_key_here`,
  `changeme`, `<YOUR_KEY>`, etc.) to reduce false positives.
- **Redacted output** — matched secrets are partially masked in reports so
  the report itself is safe to share.
- **Multiple scan modes**:
  - Scan a local file or directory
  - Clone and scan a remote GitHub repository
  - Scan full Git commit history (catches secrets that were later "removed"
    but still exist in history)
  - Scan only the currently staged diff (used by the commit hook, so scans
    stay fast)
- **Git pre-commit hook** — one command installs a hook that automatically
  scans every commit and blocks it if a HIGH/CRITICAL secret is found.
- **JSON output** for CI/CD pipeline integration, plus a `--fail-on` flag to
  control the exit code for automated gating.
- Zero third-party runtime dependencies (pure Python standard library).

## Installation

```bash
git clone https://github.com/<your-username>/secret-scanner.git
cd secret-scanner
pip install -e .
```

This installs the `secret-scan` command.

## Usage

### Scan a local file or folder

```bash
secret-scan scan ./my-project
secret-scan scan ./my-project --exclude "*.md" --exclude "tests/*"
secret-scan scan ./my-project --json report.json
secret-scan scan ./my-project --fail-on HIGH   # exit code 1 if HIGH/CRITICAL found (for CI)
```

### Scan a remote GitHub repository

```bash
secret-scan scan-repo https://github.com/org/repo.git
secret-scan scan-repo https://github.com/org/repo.git --history   # include full commit history
```

### Scan git commit history of a local repo

```bash
secret-scan scan-history . --max-commits 500
```

Catches secrets that were committed at some point and later deleted or
overwritten — the file no longer contains them, but they're still exposed in
the repo's history.

### Install the automatic pre-commit hook (recommended)

```bash
cd your-repo
secret-scan install-hook
```

From then on, every `git commit` automatically scans the staged changes and
**blocks the commit** if a `HIGH` or `CRITICAL` severity secret is detected:

```
🔎 Secret Scan Report — 2 potential issue(s) found
------------------------------------------------------------------------
[CRITICAL] AWS Access Key ID
  File     : config.py:1
  Match    : AKIA************H4PL
  Context  : AWS_ACCESS_KEY_ID = "AKIA************H4PL"
  Detector : pattern
------------------------------------------------------------------------
[CRITICAL] Stripe Live Secret Key
  File     : config.py:2
  Match    : sk_l****************************************JDLK
  Context  : STRIPE_KEY = "sk_l****************************************JDLK"
  Detector : pattern
------------------------------------------------------------------------
Summary -> CRITICAL: 2

🚫 Commit blocked: potential secret(s) at or above 'HIGH' severity found.
   Fix the issue, or bypass with `git commit --no-verify` (not recommended).
```

To intentionally bypass (not recommended): `git commit --no-verify`.

## Severity levels

| Severity | Meaning |
|----------|---------|
| CRITICAL | Confirmed high-confidence secret format (AWS keys, Stripe live keys, private key blocks, GitHub PATs, etc.) |
| HIGH     | Strong secret indicators (Slack tokens, DB connection strings with embedded creds, Twilio keys) |
| MEDIUM   | Generic patterns / entropy heuristics that are often secrets but can occasionally be false positives |
| LOW      | Reserved for low-confidence signals |

## How detection works

1. **Pattern matching** — a curated set of regexes for known secret formats
   (see `secret_scanner/patterns.py`).
2. **Entropy analysis** — for values assigned to suspiciously-named
   variables (`token`, `secret`, `key`, `password`, `auth`, `credential`),
   the tool computes Shannon entropy to flag high-randomness strings even if
   they don't match a known vendor format (see `secret_scanner/entropy.py`).
3. **Allowlist filtering** — lines containing obvious placeholder language
   (`example`, `your_`, `changeme`, `<YOUR_KEY>`, template syntax like `{{ }}`
   or `${ }`) are skipped to cut down on noise.
4. Every match is **redacted** before being shown in reports, keeping only a
   few edge characters so reports are safe to paste into tickets/Slack.

## CI/CD integration

```yaml
# example GitHub Actions step
- name: Scan for secrets
  run: |
    pip install -e .
    secret-scan scan . --fail-on HIGH
```

The command exits with code `1` if a secret at/above the given severity is
found, failing the build.

## Project structure

```
secret-scanner/
├── secret_scanner/
│   ├── patterns.py     # known secret regex signatures
│   ├── entropy.py       # Shannon entropy generic-secret detector
│   ├── scanner.py        # core scan engine (files, text, dirs)
│   ├── git_utils.py       # clone repos, diff/history scanning, hook installer
│   ├── reporter.py         # console + JSON report rendering
│   └── cli.py               # command-line interface
├── hooks/
│   └── pre-commit             # the installable git hook script
├── tests/
│   ├── fixtures/sample_leaky_config.py   # fake secrets used for tests/demo
│   └── test_scanner.py
├── setup.py
└── requirements.txt
```

## Running the tests

```bash
pip install -r requirements.txt
pytest tests/ -v
```

## Disclaimer

This tool uses heuristics (regex + entropy) and, like all secret scanners,
may produce false positives/negatives. It's meant to be one layer of defense
— always pair it with proper secrets management (vaults, environment
variables, `.gitignore`) and immediately rotate any credential that is ever
committed to version control, even if later removed (it remains in Git
history unless the history itself is rewritten).
