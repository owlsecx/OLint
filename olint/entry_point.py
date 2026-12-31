from __future__ import annotations

from .interrupt import single_interrupt
import sys

from .cli_non_interactive_mode import cli_main
from .colour_design_system import C, color
from .logging_setup import _log
from .main_menu import main_menu

# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════


def main() -> None:
    single_interrupt()
    if len(sys.argv) > 1:
        try:
            sys.exit(cli_main())
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
    else:
        try:
            main_menu()
        except KeyboardInterrupt:
            print(color(f"\n\n  [✔] Terminated — owlsec.org  🦉\n", C.YELLOW))
        except EOFError:
            print(color("\n\n  [✔] Goodbye! — owlsec.org  🦉\n", C.GREEN))
        except SystemExit:
            pass
        except Exception as exc:
            _log.exception("Fatal error")
            print(color(f"\n  [✘] Fatal: {exc}", C.RED))
            sys.exit(1)
