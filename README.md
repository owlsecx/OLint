<h1 align="center">🦉 OLint</h1>

<p align="center"><b>Static Code Security Analyzer</b><br/>
dangerous-pattern catalogue · secret & high-entropy detection · CWE mapping · multi-language</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OLint/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Scan only code you own or are explicitly permitted to assess. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OLint is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OLint scans source code off disk for dangerous patterns, security
vulnerabilities and bad practices across many languages. It combines a curated
regex pattern catalogue with secret / high-entropy-string detection (Shannon
entropy), detects the language per file, skips comments where appropriate, maps
each finding to a CWE, scores by severity and exports TXT / JSON / CSV reports.
Folder scans are threaded, with a progress display and a per-language relevant-
pattern index built once at startup.

---

## 💭 Why I built this

I wanted a dependency-free linter focused on *security*, not style: something I
could drop onto any codebase or an extracted artifact and get a fast, CWE-mapped
list of the dangerous bits — `eval`, `system(user_input)`, hardcoded secrets,
weak crypto, injection sinks — with a severity gate and machine-readable output,
without pulling in a toolchain.

---

## ✨ Features

- **Pattern catalogue** — dangerous calls, injection sinks, weak crypto, unsafe
  deserialization and more, per language
- **Secret & entropy detection** — common secret shapes plus high-entropy
  string heuristics (Shannon entropy)
- **Language detection** — by extension, with comment-aware filtering
- **CWE mapping** and **severity** scoring (critical → info), `--severity` gate
- **Threaded folder scans** with progress and skip-dir handling
- **Path safety** — resolves and confines user paths
- **Exports** — HTML / TXT / JSON / CSV / SARIF to an output directory
- Interactive menu-driven TUI (scan file / folder, last report, export, stats,
  settings) and a full non-interactive CLI
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the count

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OLint` from the
[v2.0.0 release](https://github.com/owlsecx/OLint/releases/tag/v2.0.0):

```bash
chmod +x OLint
./OLint --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OLint.git
cd OLint
python3 -m olint --help        # run in place
pip install .                  # or install the `OLint` command
```

---

## 🚀 Usage

```bash
OLint                                              # interactive menu
OLint --file app.py                                # scan a single file
OLint --folder ./src --recursive                   # scan a tree
OLint --folder ./src --severity high               # only high+ findings
OLint --file app.py --output ./reports --json --csv --txt
OLint --folder ./src --quiet --no-color            # CI-friendly
OLint --version
OLint --folder ./src --output ./reports --accept accepted.json
```

Exit codes: `0` clean, `1` findings, `2` error or not a source file.

### Accepted findings

```json
[
  {"rule": "OLINT-SECRET01", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line` and the text of a finding and may use `*` and `?`;
`expires` is optional. Accepted findings are not counted but stay listed.

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`olint/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OLint.desktop
olint/
olint/__init__.py
olint/__main__.py
olint/banner.py
olint/cli_non_interactive_mode.py
olint/colour_design_system.py
olint/cwe_map.py
olint/entry_point.py
olint/help_text.py
olint/identity_constants.py
olint/interactive_modules.py
olint/language_detect.py
olint/language_maps.py
olint/logging_setup.py
olint/main_menu.py
olint/models.py
olint/path_safety.py
olint/patterns.py
olint/scanner.py
olint/accepted.py
olint/html_report.py
olint/htmlkit.py
olint/interrupt.py
olint/matching.py
olint/secret_scan.py
olint/session_state.py
olint/severity.py
olint/ui_primitives.py
```

---

## 🔍 Transparency

OLint is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OLint/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
