from __future__ import annotations

from typing import Dict, List, Set

# ═══════════════════════════════════════════════════════════════
# LANGUAGE / EXTENSION MAPS
# ═══════════════════════════════════════════════════════════════


LANG_EXTENSIONS: Dict[str, str] = {
    ".py":   "py",
    ".js":   "js",
    ".mjs":  "js",
    ".cjs":  "js",
    ".ts":   "js",
    ".tsx":  "js",
    ".jsx":  "js",
    ".php":  "php",
    ".c":    "c",
    ".cpp":  "cpp",
    ".cc":   "cpp",
    ".cxx":  "cpp",
    ".h":    "h",
    ".hpp":  "h",
    ".sh":   "sh",
    ".bash": "bash",
    ".java": "java",
    ".go":   "go",
    ".rb":   "rb",
    ".rake": "rb",
}

COMMENT_PREFIXES: Dict[str, List[str]] = {
    "py":   ["#"],
    "js":   ["//", "/*", "*"],
    "php":  ["//", "#", "/*", "*"],
    "c":    ["//", "/*", "*"],
    "cpp":  ["//", "/*", "*"],
    "h":    ["//", "/*", "*"],
    "sh":   ["#"],
    "bash": ["#"],
    "java": ["//", "/*", "*"],
    "go":   ["//", "/*", "*"],
    "rb":   ["#"],
}

SCANNABLE_EXTENSIONS: Set[str] = set(LANG_EXTENSIONS.keys())

# Skip large/binary directories automatically
SKIP_DIRS: Set[str] = {
    ".git", ".svn", ".hg", "__pycache__", "node_modules",
    ".tox", ".venv", "venv", "env", ".env", "dist", "build",
    ".idea", ".vscode", "vendor", "target",
}


# CWE quick-map for common patterns (best-effort)
