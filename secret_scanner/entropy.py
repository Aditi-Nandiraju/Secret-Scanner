"""
entropy.py
Shannon-entropy based detection for high-randomness strings (catches secrets
that don't match a known vendor pattern, e.g. arbitrary API keys / tokens
assigned to generically-named variables).
"""

import math
import re

# Matches things like:  some_token = "xY9!kQ..."  or  SOME_KEY: 'abc123...'
ASSIGNMENT_RE = re.compile(
    r"""(?i)\b([a-z0-9_\-]*(?:token|key|secret|credential|auth|pass)[a-z0-9_\-]*)\s*[:=]\s*['"]([A-Za-z0-9+/=_\-]{16,})['"]"""
)

# Bare high-entropy tokens with no assignment context (base64/hex-ish blobs)
BARE_TOKEN_RE = re.compile(r"\b[A-Za-z0-9+/=_\-]{24,}\b")


def shannon_entropy(data: str) -> float:
    """Return the Shannon entropy (bits/char) of a string."""
    if not data:
        return 0.0
    freq = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(data)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def is_high_entropy(value: str, min_length: int = 16, threshold_b64: float = 4.3, threshold_hex: float = 3.0) -> bool:
    """
    Heuristic: flag the string as 'secret-like' if it is long enough and its
    entropy exceeds a threshold appropriate to its apparent alphabet.
    """
    if len(value) < min_length:
        return False

    is_hex = re.fullmatch(r"[0-9a-fA-F]+", value) is not None
    ent = shannon_entropy(value)

    if is_hex:
        return ent >= threshold_hex
    return ent >= threshold_b64


def find_entropy_matches(line: str):
    """
    Scan a single line and return a list of (matched_value, context_label) for
    strings that look like high-entropy secrets assigned to a suspicious
    variable name.
    """
    results = []
    for m in ASSIGNMENT_RE.finditer(line):
        var_name, value = m.group(1), m.group(2)
        if is_high_entropy(value):
            results.append((value, f"assigned to '{var_name}'"))
    return results
