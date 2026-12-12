from __future__ import annotations

import os
import re
import sys

# ═══════════════════════════════════════════════════════════════
# TERMINAL CAPABILITY DETECTION
# ═══════════════════════════════════════════════════════════════

_HAS_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None

# ═══════════════════════════════════════════════════════════════
# COLORS
# ═══════════════════════════════════════════════════════════════


class C:
    RED     = "\033[91m"   if _HAS_COLOR else ""
    GREEN   = "\033[92m"   if _HAS_COLOR else ""
    YELLOW  = "\033[93m"   if _HAS_COLOR else ""
    CYAN    = "\033[96m"   if _HAS_COLOR else ""
    WHITE   = "\033[97m"   if _HAS_COLOR else ""
    BOLD    = "\033[1m"    if _HAS_COLOR else ""
    RESET   = "\033[0m"    if _HAS_COLOR else ""
    MAGENTA = "\033[95m"   if _HAS_COLOR else ""
    BLUE    = "\033[94m"   if _HAS_COLOR else ""
    DIM     = "\033[2m"    if _HAS_COLOR else ""
    ORANGE  = "\033[38;5;208m" if _HAS_COLOR else ""


def color(text: object, clr: str) -> str:
    if not _HAS_COLOR:
        return str(text)
    return clr + str(text) + C.RESET


_ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)
