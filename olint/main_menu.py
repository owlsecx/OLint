from __future__ import annotations

import os
import sys

from .banner import banner
from .colour_design_system import C, color
from .help_text import show_help
from .identity_constants import VERSION
from .interactive_modules import module_export, module_last_report, module_scan_file, module_scan_folder, module_settings, module_stats
from .ui_primitives import clear, err, now_str, pause
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════


def main_menu() -> None:
    while True:
        clear()
        banner()
        print(color("  " + now_str(), C.DIM))

        if state._LAST_FINDINGS is not None:
            fc = C.RED if state._LAST_FINDINGS else C.GREEN
            print(
                "  "
                + color("Last scan: ", C.DIM)
                + color(f"{len(state._LAST_FINDINGS)} findings", fc)
                + color(f"  in {os.path.basename(state._LAST_FILE)}", C.DIM)
            )
        print()

        items = [
            ("1", "Scan File        ", "Analyze a single source code file",         C.GREEN),
            ("2", "Scan Folder      ", "Scan all code files in a directory",        C.CYAN),
            ("3", "Last Report      ", "View previous scan findings",               C.YELLOW),
            ("4", "Export           ", "Save JSON / CSV / TXT / HTML ",              C.MAGENTA),
            ("5", "Settings         ", "Severity filter, output dir, patterns",     C.DIM + C.WHITE),
            ("6", "Stats            ", "Pattern coverage & language breakdown",      C.BLUE),
        ]
        for num, name, desc, clr in items:
            print(
                "  " + color(f"[{num}]", clr)
                + "  " + color(name, C.WHITE)
                + " " + color("─ " + desc, C.DIM)
            )
        print()
        print(
            color("  [H]", C.YELLOW) + color("  Help           ", C.WHITE)
            + color("─ Severity levels, languages, output", C.DIM)
        )
        print(color("  [0]", C.RED) + color("  Exit", C.WHITE))
        print()
        print(color("─" * 62, C.CYAN))

        choice = input(color("\n  [»] Select option: ", C.YELLOW)).strip().upper()

        dispatch = {
            "1": (module_scan_file,   True),
            "2": (module_scan_folder, True),
            "3": (module_last_report, True),
            "4": (module_export,      True),
            "5": (module_settings,    True),
            "6": (module_stats,       True),
        }

        if choice == "0":
            print(
                color(
                    f"\n  [✔] OLint {VERSION} closed.  "
                    "khaled.s.haddad · owlsec.org\n",
                    C.CYAN,
                )
            )
            sys.exit(0)
        elif choice == "H":
            clear(); banner(); show_help(); pause()
        elif choice in dispatch:
            fn, do_pause = dispatch[choice]
            fn()
            if do_pause:
                pause()
        else:
            err("Invalid option.")
            pause()
