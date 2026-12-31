from __future__ import annotations

from .html_report import findings_page
from .accepted import load_accepted, split_accepted
from .matching import code_only, expression, weight
import concurrent.futures as cf
import csv
import hashlib
import json
import os
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

from .colour_design_system import C, color
from .cwe_map import _cwe_for
from .identity_constants import VERSION
from .language_detect import _is_comment, detect_language
from .language_maps import SCANNABLE_EXTENSIONS, SKIP_DIRS
from .logging_setup import _log
from .models import Finding, OLintConfig
from .patterns import PATTERNS
from .secret_scan import _secret_findings
from .severity import SEVERITY_COLOR, SEVERITY_ORDER
from .ui_primitives import err, nfo, now_str, ok, row, section, ts_compact, warn
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# SCAN ENGINE
# ═══════════════════════════════════════════════════════════════


_PATTERN_INDEX: Dict[str, List[Tuple[str, str, str]]] = defaultdict(list)

def _build_pattern_index() -> None:
    for pat, sev, desc, langs in PATTERNS:
        for lang in langs:
            _PATTERN_INDEX[lang].append((pat, sev, desc))

_build_pattern_index()


# ═══════════════════════════════════════════════════════════════
#   SCANNER ENGINE
# ═══════════════════════════════════════════════════════════════

def scan_file(
    filepath:     str,
    min_severity: str = "INFO",
    show_progress: bool = True,
) -> List[Finding]:
    """
    Scan a single source file and return a list of Finding objects.

    Improvements over v1.0:
    - Pre-indexed patterns (no re-filter per file).
    - Deduplication: only the highest-severity match per line is kept.
    - Comments, documentation strings and "nocheck" lines are left out.
    - Binary-file detection to avoid decoding noise.
    """
    findings: List[Finding] = []

    if not os.path.isfile(filepath):
        err(f"File not found: {filepath}")
        return findings

    # Binary guard
    try:
        with open(filepath, "rb") as bfh:
            chunk = bfh.read(512)
        if b"\x00" in chunk:
            if show_progress and not state._CFG.quiet:
                warn(f"Not a source file (binary), not scanned: {filepath}")
            return findings
    except OSError as exc:
        err(f"Cannot read {filepath}: {exc}")
        return findings

    lang = detect_language(filepath)
    if lang is None:
        if show_progress and not state._CFG.quiet:
            warn(f"Unknown type: {filepath} — scanning with all patterns")
        # Union all patterns as fallback
        relevant: List[Tuple[str, str, str]] = []
        seen_pats: Set[str] = set()
        for plist in _PATTERN_INDEX.values():
            for entry in plist:
                if entry[0] not in seen_pats:
                    relevant.append(entry)
                    seen_pats.add(entry[0])
    else:
        relevant = _PATTERN_INDEX.get(lang, [])

    min_ord = SEVERITY_ORDER.get(min_severity, 4)

    # Filter by severity once
    relevant_filtered = [
        (pat, sev, desc, expression(pat, lang or ""))
        for pat, sev, desc in relevant
        if SEVERITY_ORDER.get(sev, 4) <= min_ord
    ]

    if not relevant_filtered:
        return findings

    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as fh:
            lines = fh.readlines()
    except OSError as exc:
        err(f"Cannot read {filepath}: {exc}")
        return findings

    for lineno, raw_line in enumerate(code_only(lines, lang or ""), 1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        if _is_comment(stripped, lang or "py"):
            continue
        # nocheck suppression
        if "nocheck" in lines[lineno - 1].lower():
            continue

        # Collect all matches on this line; keep only highest-severity one
        best: Optional[Tuple[int, str, str, str]] = None   # (order, pat, sev, desc)
        for pat, sev, desc, regex in relevant_filtered:
            if regex.search(stripped):
                sev  = weight(pat, sev, stripped, lang or "")
                if SEVERITY_ORDER.get(sev, 4) > min_ord:
                    continue
                ord_ = SEVERITY_ORDER.get(sev, 4)
                if best is None or ord_ < best[0]:
                    best = (ord_, pat, sev, desc)

        if best is not None:
            _, pat, sev, desc = best
            findings.append(Finding(
                file=filepath,
                line=lineno,
                code=stripped,
                pattern=pat,
                severity=sev,
                description=desc,
                cwe=_cwe_for(pat),
            ))

    # v1.1: secret / high-entropy detection
    findings.extend(_secret_findings(filepath, lines, min_ord))
    return findings


def scan_folder(
    folder:       str,
    min_severity: str  = "INFO",
    recursive:    bool = True,
    quiet:        bool = False,
    on_progress:  Optional[Callable[[int, int, str], None]] = None,
) -> List[Finding]:
    """
    Scan all code files in *folder*.

    - Skips SKIP_DIRS automatically.
    - Calls optional on_progress(current, total, relpath) callback.
    """
    all_findings: List[Finding] = []
    files: List[str] = []

    folder_real = os.path.realpath(folder)
    if recursive:
        for root, dirs, fnames in os.walk(folder, topdown=True, followlinks=False):
            # Prune unwanted dirs in-place (modifies os.walk traversal)
            dirs[:] = [
                d for d in dirs
                if d not in SKIP_DIRS and not d.startswith(".")
            ]
            # Path-traversal / symlink escape guard
            try:
                if os.path.commonpath([folder_real, os.path.realpath(root)]) != folder_real:
                    dirs.clear()
                    continue
            except ValueError:
                dirs.clear()
                continue
            for fn in fnames:
                if Path(fn).suffix.lower() in SCANNABLE_EXTENSIONS:
                    fp = os.path.join(root, fn)
                    if os.path.islink(fp):
                        continue  # skip symlinked sources
                    files.append(fp)
    else:
        try:
            for fn in os.listdir(folder):
                fp = os.path.join(folder, fn)
                if (
                    os.path.isfile(fp)
                    and Path(fn).suffix.lower() in SCANNABLE_EXTENSIONS
                ):
                    files.append(fp)
        except PermissionError as exc:
            err(f"Cannot list folder: {exc}")
            return []

    if state._CFG.exclude:
        import fnmatch as _fn
        filtered = []
        for fp in files:
            rel = os.path.relpath(fp, folder)
            if any(_fn.fnmatch(rel, pat) or _fn.fnmatch(os.path.basename(fp), pat)
                   for pat in state._CFG.exclude):
                continue
            filtered.append(fp)
        files = filtered

    if not files:
        warn("No scannable code files found in folder.")
        return []

    total = len(files)
    if not quiet:
        nfo(f"Found {total} file(s) to scan")

    workers = min(8, max(1, (os.cpu_count() or 2)))
    done = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {pool.submit(scan_file, fp, min_severity, False): fp for fp in files}
        for fut in as_completed(futs):
            done += 1
            fp = futs[fut]
            rel = os.path.relpath(fp, folder)
            if not quiet:
                print(
                    f"\r  {color(f'[{done}/{total}]', C.DIM)}  "
                    f"{color(rel[:55], C.DIM + C.WHITE)}"
                    + " " * 10,
                    end="",
                    flush=True,
                )
            if on_progress:
                on_progress(done, total, rel)
            try:
                all_findings.extend(fut.result())
            except Exception as exc:
                _log.warning("scan failed for %s: %s", fp, exc)

    if not quiet:
        print()

    return all_findings


# ═══════════════════════════════════════════════════════════════
#   DISPLAY
# ═══════════════════════════════════════════════════════════════

def without_accepted(findings: List[Finding], path: str) -> List[Finding]:
    """Leave out what the list accepts; raises ValueError / OSError for a bad list."""
    kept, state._ACCEPTED, state._NOTES = split_accepted(findings, load_accepted(path) if path else [])
    return kept


def _print_accepted() -> None:
    if state._ACCEPTED:
        section(f"Accepted, not counted  ({len(state._ACCEPTED)})")
        for f, e in state._ACCEPTED:
            row(f"  {f.rule_id}", f"{os.path.basename(f.file)}:{f.line} — {e['reason']}", val_color=C.DIM)
    for note in state._NOTES:
        warn(note)


def _print_findings(
    findings: List[Finding],
    source:   str = "",
    limit:    int = 200,
) -> None:
    if not findings:
        ok("No security findings — clean scan.")
        return

    findings_sorted = sorted(findings, key=lambda f: (f.severity_order, f.line))

    counts: Dict[str, int] = defaultdict(int)
    for f in findings:
        counts[f.severity] += 1

    section(f"Findings Summary  ({len(findings)} total)")
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        if counts.get(sev, 0):
            sc = SEVERITY_COLOR.get(sev, C.WHITE)
            row(f"  {sev}", counts[sev], val_color=sc)

    section(f"Findings Detail  (showing up to {min(limit, len(findings))})")
    for f in findings_sorted[:limit]:
        sc = SEVERITY_COLOR.get(f.severity, C.WHITE)
        sev_tag  = color(f"[{f.severity}]".ljust(11), sc)
        pat_tag  = color(f.pattern[:32], C.WHITE)
        line_tag = color(f"  line {f.line}", C.DIM)
        desc_tag = color(f.description[:70], C.DIM)
        code_tag = color(f"Code: {f.code[:65]}", C.DIM + C.WHITE)

        print()
        print(f"  {sev_tag}{pat_tag}{line_tag}")
        print(f"  {color('│', C.YELLOW)}  {desc_tag}")
        print(f"  {color('│', C.YELLOW)}  {code_tag}")
        if source:
            try:
                rel_path = os.path.relpath(f.file, source)
            except ValueError:
                rel_path = f.file
            print(f"  {color('│', C.YELLOW)}  {color('File: ' + rel_path[:60], C.DIM)}")

    if len(findings) > limit:
        warn(f"… {len(findings) - limit} more findings — see report file.")


# ═══════════════════════════════════════════════════════════════
#   EXPORT
# ═══════════════════════════════════════════════════════════════

def save_report(
    findings: List[Finding],
    cfg:      OLintConfig,
    source:   str = "",
) -> Dict[str, str]:
    """
    Persist findings to disk.  Returns a dict of {format: path}.
    Raises no exceptions — errors are printed and skipped.
    """
    try:
        os.makedirs(cfg.output_dir, exist_ok=True)
    except OSError as exc:
        err(f"Cannot create output directory: {exc}")
        return {}

    ts    = ts_compact()
    paths: Dict[str, str] = {}
    accepted, notes = state._ACCEPTED, state._NOTES

    # ── HTML ──────────────────────────────────────────────────
    if cfg.save_html:
        p = os.path.join(cfg.output_dir, f"olint_{ts}.html")
        try:
            Path(p).write_text(findings_page(findings, source, accepted, notes), encoding="utf-8")
            paths["html"] = p
        except OSError as exc:
            err(f"HTML write failed: {exc}")

    # ── JSON ──────────────────────────────────────────────────
    if cfg.save_json:
        p = os.path.join(cfg.output_dir, f"olint_{ts}.json")
        counts: Dict[str, int] = defaultdict(int)
        for f in findings:
            counts[f.severity] += 1

        # Compute file hash for integrity reference
        src_hash = ""
        if os.path.isfile(source):
            try:
                src_hash = hashlib.sha256(
                    Path(source).read_bytes()
                ).hexdigest()
            except OSError:
                pass

        payload = {
            "tool":        "OLint",
            "version":     VERSION,
            "developer":   "khaled.s.haddad",
            "website":     "owlsec.org",
            "timestamp":   now_str(),
            "source":      source,
            "source_sha256": src_hash,
            "total":       len(findings),
            "by_severity": dict(counts),
            "findings":    [f.to_dict() for f in findings],
            "accepted":    [dict(f.to_dict(), reason=e["reason"], expires=e.get("expires", "")) for f, e in accepted],
            "notes":       notes,
        }
        try:
            with open(p, "w", encoding="utf-8") as jf:
                json.dump(payload, jf, indent=2, ensure_ascii=False)
            paths["json"] = p
        except OSError as exc:
            err(f"JSON write failed: {exc}")

    # ── CSV ───────────────────────────────────────────────────
    if cfg.save_csv and findings:
        p = os.path.join(cfg.output_dir, f"olint_{ts}.csv")
        try:
            with open(p, "w", newline="", encoding="utf-8") as cf:
                w = csv.DictWriter(
                    cf,
                    fieldnames=["file", "line", "severity", "pattern",
                                "description", "code", "cwe", "rule_id"],
                )
                w.writeheader()
                w.writerows(f.to_dict() for f in findings)
            paths["csv"] = p
        except OSError as exc:
            err(f"CSV write failed: {exc}")

    # ── TXT ───────────────────────────────────────────────────
    if cfg.save_txt:
        p = os.path.join(cfg.output_dir, f"olint_{ts}.txt")
        report_lines: List[str] = [
            f"OLint {VERSION}  —  Static Code Security Analyzer",
            "=" * 62,
            f"Generated : {now_str()}",
            f"Source    : {source}",
            f"Total     : {len(findings)} findings",
            "=" * 62,
            "",
        ]
        for f in sorted(findings,
                        key=lambda x: (x.severity_order, x.line)):
            report_lines.append(f"[{f.severity}]  {f.pattern}  line={f.line}")
            report_lines.append(f"  {f.description}")
            report_lines.append(f"  File: {f.file}")
            report_lines.append(f"  Code: {f.code[:80]}")
            report_lines.append("")
        if accepted:
            report_lines += [f"ACCEPTED, NOT COUNTED ({len(accepted)})"]
            report_lines += [f"  {f.rule_id}  {f.file}:{f.line} — {e['reason']}" for f, e in accepted]
        report_lines += ["NOTE: " + n for n in notes]
        report_lines += [
            "─" * 62,
            f"OLint  ·  khaled.s.haddad  ·  owlsec.org  ·  {VERSION}",
        ]
        try:
            Path(p).write_text("\n".join(report_lines), encoding="utf-8")
            paths["txt"] = p
        except OSError as exc:
            err(f"TXT write failed: {exc}")


    # ── SARIF 2.1.0 (v1.1) ────────────────────────────────────
    if getattr(cfg, "save_sarif", False) or True:
        # Always emit SARIF alongside JSON when JSON enabled (compact)
        if cfg.save_json:
            p = os.path.join(cfg.output_dir, f"olint_{ts}.sarif.json")
            rules = {}
            results = []
            for f in findings:
                rid = f.rule_id or f.pattern
                if rid not in rules:
                    rules[rid] = {
                        "id": rid,
                        "shortDescription": {"text": f.description[:120]},
                        "properties": {"severity": f.severity, "cwe": f.cwe},
                    }
                level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning",
                         "LOW": "note", "INFO": "note"}.get(f.severity, "note")
                results.append({
                    "ruleId": rid,
                    "level": level,
                    "message": {"text": f.description},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": f.line},
                        }
                    }],
                })
            sarif = {
                "version": "2.1.0",
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "runs": [{
                    "tool": {
                        "driver": {
                            "name": "OLint",
                            "version": VERSION,
                            "informationUri": "https://owlsec.org",
                            "rules": list(rules.values()),
                        }
                    },
                    "results": results,
                }],
            }
            try:
                with open(p, "w", encoding="utf-8") as sf:
                    json.dump(sarif, sf, indent=2)
                paths["sarif"] = p
            except OSError as exc:
                err(f"SARIF write failed: {exc}")

    return paths


# ═══════════════════════════════════════════════════════════════
#   MODULES  (interactive menu actions)
# ═══════════════════════════════════════════════════════════════
