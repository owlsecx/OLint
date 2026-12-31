from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import List

from .severity import SEVERITY_ORDER

# ═══════════════════════════════════════════════════════════════
# DATA MODELS
# ═══════════════════════════════════════════════════════════════


@dataclass
class Finding:
    file:        str
    line:        int
    code:        str
    pattern:     str
    severity:    str
    description: str
    cwe:         str = ""
    rule_id:     str = ""

    def __post_init__(self) -> None:
        self.code = self.code.strip()
        if not self.rule_id:
            self.rule_id = "OLINT-" + hashlib.md5(self.pattern.encode()).hexdigest()[:8].upper()

    def to_dict(self) -> dict:
        return {
            "file":        self.file,
            "line":        self.line,
            "severity":    self.severity,
            "pattern":     self.pattern,
            "description": self.description,
            "code":        self.code,
            "cwe":         self.cwe,
            "rule_id":     self.rule_id,
        }

    @property
    def severity_order(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 4)


# ═══════════════════════════════════════════════════════════════
#   CONFIG DATACLASS
# ═══════════════════════════════════════════════════════════════

@dataclass
class OLintConfig:
    min_severity: str  = "INFO"
    recursive:    bool = True
    output_dir:   str  = "olint_results"
    save_json:    bool = True
    save_csv:     bool = True
    save_txt:     bool = True
    quiet:        bool = False
    save_sarif:   bool = True
    save_html:    bool = True
    accept_file:  str  = ""
    exclude:      List[str] = field(default_factory=list)

    def clone(self) -> "OLintConfig":
        return OLintConfig(**asdict(self))


# ═══════════════════════════════════════════════════════════════
#   GLOBAL STATE
# ═══════════════════════════════════════════════════════════════
