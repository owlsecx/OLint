from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from .ui_primitives import err

# ═══════════════════════════════════════════════════════════════
# PATH SAFETY
# ═══════════════════════════════════════════════════════════════


def safe_resolve(user_path: str, allow_root: Optional[str] = None) -> Optional[str]:
    """Resolve path safely; reject null bytes and optional root escape."""
    if not user_path or "\x00" in user_path:
        return None
    try:
        resolved = Path(os.path.expanduser(user_path)).resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return None
    # Refuse obvious traversal attempts that stay unresolved as relative escapes
    if ".." in Path(user_path).parts and allow_root:
        try:
            resolved.relative_to(Path(allow_root).resolve())
        except ValueError:
            return None
    if allow_root:
        try:
            resolved.relative_to(Path(allow_root).resolve())
        except ValueError:
            err(f"Path escapes allowed root: {resolved}")
            return None
    return str(resolved)
