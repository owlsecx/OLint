from __future__ import annotations

from typing import List, Tuple

from .colour_design_system import C, color, strip_ansi

# ═══════════════════════════════════════════════════════════════
# HELP
# ═══════════════════════════════════════════════════════════════


def show_help() -> None:
    W = 60
    border = color("║", C.CYAN)

    def _padded(inner: str, width: int = W) -> str:
        visible = len(strip_ansi(inner))
        pad = max(width - visible, 0)
        return border + inner + " " * pad + border

    print()
    print(color("╔" + "═" * W + "╗", C.CYAN))
    print(_padded(color("       OLint — Help & Usage                         ", C.BOLD + C.WHITE)))
    print(color("╠" + "═" * W + "╣", C.CYAN))

    sections: List[Tuple[str, List[str]]] = [
        ("DESCRIPTION", [
            "Static source code analysis for security vulnerabilities.",
            "Detects dangerous patterns across 8 languages.",
        ]),
        ("MODES", [
            "[1] Scan File     — analyze a single source file",
            "[2] Scan Folder   — scan all code files in directory",
            "[3] Last Report   — view last scan findings",
            "[4] Export        — save JSON / CSV / TXT report",
            "[5] Settings      — language rules, severity filter",
            "[6] Stats         — pattern coverage & language breakdown",
        ]),
        ("SEVERITY LEVELS", [
            color("CRITICAL  ", C.RED + C.BOLD)  + "Arbitrary code/command execution",
            color("HIGH      ", C.RED)            + "Injection, deserialization, RCE",
            color("MEDIUM    ", C.YELLOW)          + "Path traversal, resource leaks",
            color("LOW       ", C.GREEN)           + "Weak crypto, info disclosure",
            color("INFO      ", C.CYAN)            + "Untrusted input, external calls",
        ]),
        ("LANGUAGES", [
            "Python · C/C++ · JavaScript · PHP · Bash",
            "Java · Go · Ruby",
        ]),
        ("SUPPRESSION", [
            "Add  # nocheck  or  // nocheck  to suppress a line.",
        ]),
        ("CLI FLAGS", [
            "--file PATH       scan a single file (non-interactive)",
            "--folder PATH     scan a folder (non-interactive)",
            "--severity LEVEL  min severity (default: INFO)",
            "--recursive       enable recursive folder scan",
            "--no-color        disable ANSI colour output",
            "--output DIR      set output directory",
            "--json/--csv/--txt  enable specific output formats",
            "--exclude GLOB     skip matching relative paths",
            "--quiet           suppress progress output",
            "--version         show version and exit",
        ]),
        ("OUTPUT FILES", [
            "olint_<ts>.json  — full structured report",
            "olint_<ts>.csv   — findings table",
            "olint_<ts>.txt   — readable report",
        ]),
    ]

    for title, lines in sections:
        hline = "  ┌─ " + title
        print(_padded(color(hline, C.YELLOW)))
        for line in lines:
            inner = "  │  " + line
            print(_padded(inner))
        print(_padded(""))
    print(color("╚" + "═" * W + "╝", C.CYAN))
    print()
