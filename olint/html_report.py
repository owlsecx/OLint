from __future__ import annotations

import os
from typing import Any, Dict, List, Tuple

from .htmlkit import html_bars, html_chip, html_page, html_search, html_table, html_tiles
from .identity_constants import VERSION, __author__, __website__
from .models import Finding
from .ui_primitives import now_str

# ═══════════════════════════════════════════════════════════════
# HTML REPORT
# ═══════════════════════════════════════════════════════════════

_LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def findings_page(findings: List[Finding], source: str, accepted: List[Tuple[Finding, Dict[str, str]]],
                  notes: List[str]) -> str:
    """Self-contained report page; the scanned code in it is escaped."""
    count = {s: sum(f.severity == s for f in findings) for s in _LEVELS}
    files: Dict[str, int] = {}
    for f in findings:
        files[f.file] = files.get(f.file, 0) + 1
    base = source if os.path.isdir(source) else os.path.dirname(source)
    name = lambda f: (os.path.relpath(f.file, base) if base else f.file) + f":{f.line}"
    chip = lambda f: (html_chip(f.severity, f.severity.lower()), "n")
    body = html_tiles([(s.capitalize(), count[s], "findings") for s in _LEVELS])
    if len(files) > 1:
        top = sorted(files.items(), key=lambda x: -x[1])[:10]
        body += html_bars("Files with most findings", [(os.path.basename(p), n) for p, n in top])
    if findings:
        rows: List[List[Any]] = [[chip(f), f.rule_id, f.description, name(f), f.code[:200], f.cwe]
                                 for f in sorted(findings, key=lambda f: (f.severity_order, f.file, f.line))]
        body += "<h2>Findings</h2>" + html_search("Filter by rule, file, code…") + html_table(
            ["Severity", "Rule", "Finding", "Where", "Code", "CWE"], rows, find=True)
    else:
        body += "<h2>No findings</h2>"
    if accepted:
        body += "<h2>Accepted, not counted</h2>" + html_table(
            ["Severity", "Rule", "Where", "Reason", "Until"],
            [[chip(f), f.rule_id, name(f), e["reason"], e.get("expires") or "–"] for f, e in accepted])
    return html_page("OLint", VERSION, f"{__author__} · {__website__}", "source code report",
                     [("Generated", now_str()), ("Source", source)], body, "; ".join(notes))
