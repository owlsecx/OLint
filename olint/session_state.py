from __future__ import annotations

from typing import List, Optional

from .models import Finding, OLintConfig

# ═══════════════════════════════════════════════════════════════
# SESSION STATE
# ═══════════════════════════════════════════════════════════════
# Mutable, reassigned-at-runtime globals shared across modules.
# Always access these qualified (session_state._CFG, ...) so every
# module sees the live value after reassignment.

_CFG            = OLintConfig()
_LAST_FINDINGS: Optional[List[Finding]] = None
_LAST_FILE:     str = ""
_ACCEPTED:      list = []      # (finding, entry) left out by the accepted list
_NOTES:         List[str] = []
