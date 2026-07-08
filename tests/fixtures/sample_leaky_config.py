# Example config file intentionally containing FAKE secrets for scanner testing/demo.
# None of these are real credentials.

AWS_ACCESS_KEY_ID = "AKIAT7ZQFVBKX2NJH4PL"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYqW4tZ9kLmR8p2"

GITHUB_TOKEN = "ghp_xWQHMbEc2SzqLpuo4AFPXa2av8fIPN3vyZ1M"

STRIPE_KEY = "sk_live_51H8f2kASD9f0aslkASDLKSAJDLKASJDLKASJDLK"

DATABASE_URL = "postgres://admin:SuperSecretPass123@db.internal.corp.local:5432/prod"

SLACK_WEBHOOK = "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"

password = "N7$qLp29zX!fw2"

api_key = "zk29LpQm3vRt8sWnB6cXyU1dEaFhJk0o"

-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA3T3vjMZbecc+examplekeymaterialforfakeprivate
-----END RSA PRIVATE KEY-----

# This one should NOT be flagged (placeholder/example pattern):
API_KEY = "your_api_key_here"
DB_PASSWORD = "changeme"
