from __future__ import annotations

from typing import Dict

from .colour_design_system import C

# ═══════════════════════════════════════════════════════════════
# SEVERITY
# ═══════════════════════════════════════════════════════════════


SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 0,
    "HIGH":     1,
    "MEDIUM":   2,
    "LOW":      3,
    "INFO":     4,
}

SEVERITY_COLOR: Dict[str, str] = {
    "CRITICAL": C.RED + C.BOLD,
    "HIGH":     C.RED,
    "MEDIUM":   C.YELLOW,
    "LOW":      C.GREEN,
    "INFO":     C.CYAN,
}

# ═══════════════════════════════════════════════════════════════
#   PATTERN DATABASE
#   Each entry: (pattern, severity, description, [languages])
#   Patterns use plain substring matching for speed;
#   regex-based patterns are wrapped with re.compile() below.
# ═══════════════════════════════════════════════════════════════

# Type alias for raw pattern tuple
