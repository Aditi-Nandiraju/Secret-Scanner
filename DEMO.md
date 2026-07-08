# Demo Script (for the submission video)

Run these commands in order while screen-recording — this walks through
every required capability: scanning files, scanning a GitHub repo, and
automatic scanning on commit.

```bash
# 0. Install
git clone https://github.com/<your-username>/secret-scanner.git
cd secret-scanner
pip install -e .

# 1. Run the test suite (shows the detectors work)
pytest tests/ -v

# 2. Scan a file with known fake secrets in it
secret-scan scan tests/fixtures/sample_leaky_config.py

# 3. Scan a public GitHub repo directly by URL
secret-scan scan-repo https://github.com/octocat/Hello-World.git

# 4. Set up a scratch repo and install the pre-commit hook
mkdir /tmp/demo-repo && cd /tmp/demo-repo
git init
cd /path/to/secret-scanner   # wherever you cloned this tool
secret-scan install-hook /tmp/demo-repo
cd /tmp/demo-repo

# 5. Try to commit a secret -> should be BLOCKED
cat > config.py << 'EOF'
AWS_ACCESS_KEY_ID = "AKIAT7ZQFVBKX2NJH4PL"
STRIPE_KEY = "sk_live_51H8f2kASD9f0aslkASDLKSAJDLKASJDLKASJDLK"
EOF
git add config.py
git commit -m "add config"     # <-- watch this get blocked with a report

# 6. Fix it and commit again -> should SUCCEED
echo "AWS_ACCESS_KEY_ID = os.environ['AWS_ACCESS_KEY_ID']" > config.py
git add config.py
git commit -m "add config (fixed)"

# 7. (Optional) Show history scanning catches secrets even after they're
#    removed in a later commit
git commit --no-verify -am "oops, committing directly with --no-verify"
secret-scan scan-history .
```

Talking points to narrate while recording:
- Explain the problem: secrets accidentally committed to repos are one of
  the most common real-world breach causes.
- Show the CRITICAL/HIGH/MEDIUM severity report and point out redaction
  (the actual key values are masked in the output).
- Emphasize the pre-commit hook: this is what makes the tool run
  "whenever we commit changes" automatically, with no manual step.
- Show that `scan-history` still finds a secret that was removed from the
  working tree but remains in a past commit — a common false sense of
  security ("I deleted it so it's fine").
