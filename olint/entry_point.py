from __future__ import annotations

import signal
import sys

from .cli_non_interactive_mode import cli_main
from .colour_design_system import C, color
from .logging_setup import _log
from .main_menu import main_menu

# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════


def _sigint_handler(sig: int, frame: object) -> None:  # noqa: ARG001
    print(
        color("\n\n  [!]", C.ORANGE)
        + color(f" Interrupted — owlsec.org  🦉\n", C.YELLOW)
    )
    sys.exit(0)


def main() -> None:
    signal.signal(signal.SIGINT, _sigint_handler)

    # If CLI flags are present, use non-interactive mode
    cli_flags = {"--file", "--folder", "--severity", "--version",
                 "--recursive", "--no-recursive", "--output",
                 "--json", "--no-json", "--csv", "--no-csv",
                 "--txt", "--no-txt", "--no-color", "--quiet",
                 "--exclude", "--help", "-h"}
    has_cli = any(a in cli_flags or a.startswith("--file=") or
                  a.startswith("--folder=") or a.startswith("--exclude=")
                  for a in sys.argv[1:])

    if has_cli:
        sys.exit(cli_main())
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
