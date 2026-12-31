from __future__ import annotations

from pathlib import Path
from typing import Optional

from .language_maps import COMMENT_PREFIXES, LANG_EXTENSIONS

# ═══════════════════════════════════════════════════════════════
# LANGUAGE DETECTION
# ═══════════════════════════════════════════════════════════════


def detect_language(filepath: str) -> Optional[str]:
    ext = Path(filepath).suffix.lower()
    return LANG_EXTENSIONS.get(ext)


def _is_comment(line: str, lang: str) -> bool:
    s = line.strip()
    prefixes = COMMENT_PREFIXES.get(lang, ["#", "//"])
    return any(s.startswith(p) for p in prefixes)


# ═══════════════════════════════════════════════════════════════
#   FINDING DATACLASS
# ═══════════════════════════════════════════════════════════════
