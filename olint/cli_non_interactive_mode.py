from __future__ import annotations

from .scanner import _print_accepted
from .scanner import without_accepted
from .accepted import load_accepted
from .severity import SEVERITY_COLOR
import argparse
import os
import time
from typing import List, Optional

from .banner import banner
from .colour_design_system import C, color
from .identity_constants import VERSION
from .models import OLintConfig
from .path_safety import safe_resolve
from .scanner import _print_findings, save_report, scan_file, scan_folder
from .severity import SEVERITY_ORDER
from .ui_primitives import err, nfo, ok, row
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


def cli_main(argv: Optional[List[str]] = None) -> int:
    """
    Non-interactive CLI interface.
    Returns an exit code: 0 = clean, 1 = findings, 2 = error.
    """
    ap = argparse.ArgumentParser(
        prog="OLint",
        description="OLint — Static Code Security Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--file",      metavar="PATH",  help="Scan a single file")
    ap.add_argument("--folder",    metavar="PATH",  help="Scan a folder")
    ap.add_argument("--severity",  metavar="LEVEL", default="INFO", type=str.upper,
                    choices=list(SEVERITY_ORDER.keys()),
                    help="Minimum severity (default: INFO)")
    ap.add_argument("--recursive", action="store_true", default=True,
                    help="Recursive folder scan (default: on)")
    ap.add_argument("--no-recursive", dest="recursive", action="store_false")
    ap.add_argument("--output",    metavar="DIR",   default="olint_results",
                    help="Output directory (default: olint_results)")
    ap.add_argument("--json",      action="store_true",  dest="save_json",  default=True)
    ap.add_argument("--no-json",   action="store_false", dest="save_json")
    ap.add_argument("--csv",       action="store_true",  dest="save_csv",   default=True)
    ap.add_argument("--no-csv",    action="store_false", dest="save_csv")
    ap.add_argument("--txt",       action="store_true",  dest="save_txt",   default=True)
    ap.add_argument("--no-txt",    action="store_false", dest="save_txt")
    ap.add_argument("--html",      action="store_true",  dest="save_html",  default=True)
    ap.add_argument("--no-html",   action="store_false", dest="save_html")
    ap.add_argument("--accept",    metavar="FILE", default="",
                    help="JSON list of accepted findings (see the README)")
    ap.add_argument("--no-color",  action="store_true",  help="Disable colour output")
    ap.add_argument("--quiet",     action="store_true",  help="Suppress progress output")
    ap.add_argument("--exclude",   action="append", default=[], metavar="GLOB",
                    help="Exclude files matching GLOB (repeatable)")
    ap.add_argument("--version",   action="version",
                    version=f"OLint {VERSION} — owlsec.org")

    args = ap.parse_args(argv)

    # Honour --no-color at parse time
    if args.no_color:
        for attr in dir(C):
            if not attr.startswith("_"):
                setattr(C, attr, "")
        SEVERITY_COLOR.update(dict.fromkeys(SEVERITY_COLOR, ""))

    if not args.file and not args.folder:
        ap.print_help()
        return 2

    cfg = OLintConfig(
        min_severity=args.severity,
        recursive=args.recursive,
        output_dir=args.output,
        save_json=args.save_json,
        save_csv=args.save_csv,
        save_txt=args.save_txt,
        quiet=args.quiet,
        exclude=list(args.exclude or []),
        save_html=args.save_html,
        accept_file=args.accept,
    )
    state._CFG = cfg

    if cfg.accept_file:
        try:
            load_accepted(cfg.accept_file)
        except (OSError, ValueError) as exc:
            err(str(exc))
            return 2

    banner()

    t0 = time.perf_counter()

    if args.file:
        fp = safe_resolve(args.file)
        if not fp or not os.path.isfile(fp):
            err(f"File not found or unsafe: {args.file}")
            return 2
        with open(fp, "rb") as fh:
            if b"\x00" in fh.read(512):
                err(f"Not a source file (binary), not scanned: {fp}")
                return 2
        nfo(f"Scanning file: {fp}")
        findings = scan_file(fp, cfg.min_severity)
        source   = fp
    else:
        folder = safe_resolve(args.folder)
        if not folder or not os.path.isdir(folder):
            err(f"Folder not found or unsafe: {args.folder}")
            return 2
        nfo(f"Scanning folder: {folder}  (recursive={cfg.recursive})")
        findings = scan_folder(
            folder, cfg.min_severity, cfg.recursive, quiet=cfg.quiet
        )
        source = folder

    findings = without_accepted(findings, cfg.accept_file)
    elapsed = time.perf_counter() - t0

    print(color("─" * 62, C.DIM))
    _print_findings(findings, source=source)
    _print_accepted()

    print()
    row("Findings", len(findings), val_color=C.RED if findings else C.GREEN)
    row("Time",     f"{elapsed:.3f}s", val_color=C.DIM)

    if findings and (cfg.save_json or cfg.save_csv or cfg.save_txt or cfg.save_html):
        paths = save_report(findings, cfg, source)
        for fmt, p in paths.items():
            ok(f"{fmt.upper()}: {p}")

    return 1 if findings else 0


# ═══════════════════════════════════════════════════════════════
#   MAIN MENU
# ═══════════════════════════════════════════════════════════════
