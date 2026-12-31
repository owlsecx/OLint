from __future__ import annotations

from .scanner import _print_accepted
from .scanner import without_accepted
import os
import time
from collections import defaultdict
from typing import Dict

from .banner import banner
from .colour_design_system import C, color
from .language_detect import detect_language
from .path_safety import safe_resolve
from .patterns import PATTERNS
from .scanner import _print_findings, save_report, scan_file, scan_folder
from .severity import SEVERITY_COLOR
from .ui_primitives import _prompt, _prompt_bool, _prompt_int, clear, err, nfo, ok, print_header, row, section, warn
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


def module_scan_file() -> None:
    clear(); banner()
    print_header("Scan File")
    print()

    cfg      = state._CFG
    filepath = _prompt("Source file path")
    if not filepath:
        err("No path provided."); return

    filepath = safe_resolve(filepath)
    if not filepath:
        err("Invalid or unsafe path."); return

    if not os.path.isfile(filepath):
        err(f"File not found: {filepath}"); return

    lang = detect_language(filepath)
    nfo(f"File    : {os.path.basename(filepath)}")
    nfo(f"Lang    : {lang or 'unknown — scanning with all patterns'}")
    nfo(f"Min sev : {cfg.min_severity}")
    print()

    nfo("Scanning…")
    t0 = time.perf_counter()
    findings = scan_file(filepath, cfg.min_severity)
    elapsed  = time.perf_counter() - t0

    try:
        findings = without_accepted(findings, cfg.accept_file)
    except (OSError, ValueError) as exc:
        err(f"Accepted list not used: {exc}")
    state._LAST_FINDINGS = findings
    state._LAST_FILE     = filepath

    print(color("─" * 62, C.DIM))
    _print_findings(findings, source=os.path.dirname(filepath))
    _print_accepted()

    print()
    row("File",     os.path.basename(filepath))
    row("Findings", len(findings), val_color=C.RED if findings else C.GREEN)
    row("Time",     f"{elapsed:.3f}s", val_color=C.DIM)

    if cfg.save_json or cfg.save_csv or cfg.save_txt or cfg.save_html:
        paths = save_report(findings, cfg, filepath)
        for fmt, p in paths.items():
            ok(f"{fmt.upper()}: {p}")
    elif not findings:
        ok("Clean file — no security findings.")


def module_scan_folder() -> None:
    clear(); banner()
    print_header("Scan Folder")
    print()

    cfg    = state._CFG
    folder = _prompt("Folder path")
    if not folder:
        err("No path provided."); return

    folder = safe_resolve(folder)
    if not folder:
        err("Invalid or unsafe path."); return

    if not os.path.isdir(folder):
        err(f"Folder not found: {folder}"); return

    cfg.recursive = _prompt_bool("Recursive scan (subfolders)?", cfg.recursive)
    nfo(f"Folder    : {folder}")
    nfo(f"Recursive : {cfg.recursive}")
    nfo(f"Min sev   : {cfg.min_severity}")
    print()

    t0 = time.perf_counter()
    findings = scan_folder(
        folder, cfg.min_severity, cfg.recursive, quiet=cfg.quiet
    )
    elapsed = time.perf_counter() - t0

    try:
        findings = without_accepted(findings, cfg.accept_file)
    except (OSError, ValueError) as exc:
        err(f"Accepted list not used: {exc}")
    state._LAST_FINDINGS = findings
    state._LAST_FILE     = folder

    print(color("─" * 62, C.DIM))
    _print_findings(findings, source=folder)
    _print_accepted()

    print()
    row("Folder",   folder[:50])
    row("Findings", len(findings), val_color=C.RED if findings else C.GREEN)
    row("Time",     f"{elapsed:.3f}s", val_color=C.DIM)

    if (cfg.save_json or cfg.save_csv or cfg.save_txt or cfg.save_html) and findings:
        paths = save_report(findings, cfg, folder)
        for fmt, p in paths.items():
            ok(f"{fmt.upper()}: {p}")


def module_last_report() -> None:
    clear(); banner()
    print_header("Last Report")
    print()

    if state._LAST_FINDINGS is None:
        warn("No results yet — run a scan first."); return

    nfo(f"Source: {state._LAST_FILE}")
    nfo(f"Total findings: {len(state._LAST_FINDINGS)}")
    limit = _prompt_int("Max findings to display", 50, 1, 9999)
    print(color("─" * 62, C.DIM))
    _print_findings(state._LAST_FINDINGS, source=state._LAST_FILE, limit=limit)


def module_export() -> None:
    clear(); banner()
    print_header("Export Report")
    print()

    if not state._LAST_FINDINGS:
        warn("No results to export — run a scan first."); return

    cfg   = state._CFG
    paths = save_report(state._LAST_FINDINGS, cfg, state._LAST_FILE)
    for fmt, p in paths.items():
        ok(f"{fmt.upper()}: {p}")


def module_settings() -> None:
    clear(); banner()
    print_header("Settings")
    print()
    cfg = state._CFG

    section("Scan")
    row("Min severity", cfg.min_severity)
    row("Recursive",   cfg.recursive)
    row("Quiet mode",  cfg.quiet)

    section("Output")
    row("Output dir",  cfg.output_dir)
    row("Save JSON",   cfg.save_json)
    row("Save CSV",    cfg.save_csv)
    row("Save TXT",    cfg.save_txt)
    row("Save HTML",   cfg.save_html)
    row("Accepted list", cfg.accept_file or "—")

    section("Pattern Coverage")
    lang_counts: Dict[str, int] = defaultdict(int)
    for _, _, _, langs in PATTERNS:
        for lang in langs:
            lang_counts[lang] += 1
    row("Total patterns", len(PATTERNS))
    for lang, cnt in sorted(lang_counts.items()):
        row(f"  {lang}", f"{cnt} patterns", val_color=C.DIM)

    print()
    if not _prompt_bool("Edit settings?"):
        return

    sevs = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    section("Severity filter")
    for i, s in enumerate(sevs, 1):
        sc = SEVERITY_COLOR.get(s, C.WHITE)
        print(f"  {color(str(i) + '.', C.DIM)}  {color(s, sc)}")
    print()
    idx = _prompt_int(
        "Select min severity [1-5]",
        sevs.index(cfg.min_severity) + 1,
        1, 5,
    )
    cfg.min_severity = sevs[idx - 1]

    cfg.recursive  = _prompt_bool("Recursive folder scan?", cfg.recursive)
    cfg.quiet      = _prompt_bool("Quiet mode?",            cfg.quiet)
    cfg.output_dir = _prompt("Output directory",             cfg.output_dir)
    cfg.save_json  = _prompt_bool("Save JSON?",              cfg.save_json)
    cfg.save_csv   = _prompt_bool("Save CSV?",               cfg.save_csv)
    cfg.save_txt   = _prompt_bool("Save TXT?",               cfg.save_txt)
    cfg.save_html  = _prompt_bool("Save HTML?",              cfg.save_html)
    cfg.accept_file = _prompt("Accepted list (JSON file, blank for none)", cfg.accept_file)
    print()
    ok("Settings updated.")


def module_stats() -> None:
    clear(); banner()
    print_header("Pattern Statistics")
    print()

    by_sev: Dict[str, int] = defaultdict(int)
    by_lang: Dict[str, int] = defaultdict(int)
    for _, sev, _, langs in PATTERNS:
        by_sev[sev] += 1
        for lang in langs:
            by_lang[lang] += 1

    section("By Severity")
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        sc = SEVERITY_COLOR.get(sev, C.WHITE)
        row(f"  {sev}", by_sev.get(sev, 0), val_color=sc)

    section("By Language")
    for lang, cnt in sorted(by_lang.items(), key=lambda x: -x[1]):
        row(f"  {lang}", f"{cnt} patterns", val_color=C.DIM)

    row("Total patterns", len(PATTERNS), val_color=C.WHITE)
    print()


# ═══════════════════════════════════════════════════════════════
#   CLI  (non-interactive mode)
# ═══════════════════════════════════════════════════════════════
