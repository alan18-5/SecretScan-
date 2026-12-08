"""Shannon-entropy detector for secrets that no regex rule knows about."""
from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterator

_TOKEN = re.compile(r"""(?:^|["'`=:\s(])([A-Za-z0-9+/_\-=]{20,200})(?=$|["'`\s,;)])""")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_CONTEXT = re.compile(r"(?i)(secret|token|passw|api.?key|credential|private)")
_INTEGRITY = re.compile(r"(?i)(integrity|sha(?:256|384|512)-|checksum)")


def shannon(data: str) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def _threshold(length: int) -> float:
    # Entropy is bounded by log2(length); scale the bar so short tokens can still qualify.
    return min(4.5, 0.9 * math.log2(length))


def _is_candidate(token: str, has_context: bool) -> bool:
    ent = shannon(token)
    if _HEX.match(token):
        # Hex strings are usually hashes/commit ids; only flag them next to a sensitive keyword.
        return has_context and len(token) >= 32 and ent >= 3.0
    classes = (any(c.islower() for c in token), any(c.isupper() for c in token),
               any(c.isdigit() for c in token))
    if not all(classes):
        return False
    return ent >= _threshold(len(token))


def high_entropy_tokens(line: str) -> Iterator[tuple[int, int, str, float]]:
    if _INTEGRITY.search(line):
        return
    ctx = bool(_CONTEXT.search(line))
    for m in _TOKEN.finditer(line):
        tok = m.group(1)
        if _is_candidate(tok, ctx):
            yield m.start(1), m.end(1), tok, shannon(tok)
