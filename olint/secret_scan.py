from __future__ import annotations

import re
from collections import defaultdict
from typing import Dict, List

from .models import Finding
from .severity import SEVERITY_ORDER

# ═══════════════════════════════════════════════════════════════
# SECRET / ENTROPY SCAN
# ═══════════════════════════════════════════════════════════════


_SECRET_RE = re.compile(
    r"(?i)(api[_-]?key|secret|token|passwd|password|authorization|bearer)"
    r"""\s*[=:]\s*['\"]([A-Za-z0-9_\-+/=]{16,})['\"]"""
)
_HIGH_ENTROPY_RE = re.compile(r"""['\"]([A-Za-z0-9_\-+/=]{32,})['\"]""")


def _shannon(s: str) -> float:
    if not s:
        return 0.0
    from math import log2
    freq: Dict[str, int] = defaultdict(int)
    for ch in s:
        freq[ch] += 1
    n = len(s)
    return -sum((c / n) * log2(c / n) for c in freq.values())


def _secret_findings(filepath: str, lines: List[str], min_ord: int) -> List["Finding"]:
    """Detect hardcoded secrets / high-entropy literals (new in v1.1)."""
    out: List[Finding] = []
    if SEVERITY_ORDER["HIGH"] > min_ord:
        return out
    for lineno, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or "nocheck" in stripped.lower():
            continue
        m = _SECRET_RE.search(stripped)
        if m:
            out.append(Finding(
                file=filepath, line=lineno, code=stripped[:120],
                pattern="hardcoded-secret", severity="HIGH",
                description=f"Possible hardcoded secret ({m.group(1)})",
                cwe="CWE-798", rule_id="OLINT-SECRET01",
            ))
            continue
        for hm in _HIGH_ENTROPY_RE.finditer(stripped):
            token = hm.group(1)
            if _shannon(token) >= 4.2:
                out.append(Finding(
                    file=filepath, line=lineno, code=stripped[:120],
                    pattern="high-entropy-literal", severity="MEDIUM",
                    description="High-entropy string literal — possible credential/key",
                    cwe="CWE-798", rule_id="OLINT-ENTROPY1",
                ))
                break
    return out
