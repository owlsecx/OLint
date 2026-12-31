from __future__ import annotations

import ast
import io
import re
import tokenize
from typing import Dict, List, Pattern, Tuple

# ═══════════════════════════════════════════════════════════════
# WHERE A PATTERN COUNTS
# ═══════════════════════════════════════════════════════════════
# The catalogue holds plain text. Here each entry becomes an expression that
# respects word limits, so "compile(" is not found in "re.compile(" and "DES"
# not in "DESCRIPTION".

# functions of the language itself: a method of the same name is something else
_BUILTIN = {"eval(", "exec(", "compile(", "__import__(", "open(", "input(", "system(", "popen(",
            "passthru(", "assert(", "md5(", "sha1(", "rand(", "send(", "Template(", "Function("}
_ASSIGNED = re.compile(r"^(password|secret|api_key|TOKEN) ?=$")
_SPECIAL = {
    "TLSv1":     r"(?<![A-Za-z0-9])TLSv1(?![A-Za-z0-9]|[._][23])",
    "scanf(":    r"(?<!\w)[sf]?scanf\s*\(",
    "execute(f": r"\bexecute\(\s*[rR]?[fF][\"']",
    "execute(":  r"\.execute\s*\(",
    "curl | bash": r"\bcurl\b[^|;]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b",
    "wget | bash": r"\bwget\b[^|;]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b",
}
_CACHE: Dict[Tuple[str, str], Pattern[str]] = {}

# SQL text is only a risk when something is put into it on the same line
_SQL = {"SELECT * FROM", "INSERT INTO", "DELETE FROM", "DROP TABLE", "UPDATE ", "WHERE ", "UNION SELECT", "execute("}
_DYNAMIC = re.compile(r"""["']\s*(?:\+|%\s*[\w(]|\.\s*\$)|\+\s*["']|\.format\s*\(|\b[rR]?[fF]["']|\$\{|["'][^"']*\$\w""")
_C_FAMILY = {"c", "cpp", "h"}


def expression(pattern: str, lang: str) -> Pattern[str]:
    key = (pattern, lang)
    if key not in _CACHE:
        assigned = _ASSIGNED.match(pattern)
        if pattern in _SPECIAL:
            text = _SPECIAL[pattern]
        elif assigned:                      # a name that gets a literal value
            text = assigned[1] + r"""\s*={1,2}\s*[rbuRBU]?["'][^"'\s]"""
        else:
            text = re.escape(pattern)
            if pattern[0].isalnum() or pattern[0] == "_":
                limit = r"[A-Za-z0-9]" if pattern[-1].isalnum() else r"\w"
                before = rf"(?<!{limit})"
                if pattern in _BUILTIN and lang not in ("js", "java", "go"):
                    before = r"(?:(?<=builtins\.)|(?<![\w.>:$]))(?<!def )(?<!function )"
                text = before + text
            if pattern[-1].isalnum():
                text += r"(?![A-Za-z0-9])"
        _CACHE[key] = re.compile(text)
    return _CACHE[key]


def weight(pattern: str, severity: str, line: str, lang: str) -> str:
    """Severity in this line: fixed SQL and fixed format strings are only noted."""
    if pattern in _SQL and not _DYNAMIC.search(line):
        return "INFO"
    if pattern == "printf(" and lang in _C_FAMILY and re.search(r"(?<!\w)printf\s*\(\s*[L]?\"", line):
        return "INFO"
    return severity


# ═══════════════════════════════════════════════════════════════
# CODE WITHOUT COMMENTS
# ═══════════════════════════════════════════════════════════════

def _python_code(lines: List[str]) -> List[str]:
    text, out = "".join(lines), list(lines)
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                row, col = tok.start
                out[row - 1] = out[row - 1][:col]
        for node in ast.walk(ast.parse(text)):       # a string that is a statement: documentation
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                for row in range(node.lineno, (node.end_lineno or node.lineno) + 1):
                    out[row - 1] = ""
    except (SyntaxError, ValueError, tokenize.TokenError, RecursionError):
        pass
    return out


_PIECE = re.compile(r"""//|/\*|\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'""")


def _block_code(lines: List[str]) -> List[str]:
    """Languages with // and /* */; text in quotes is kept."""
    out, inside = [], False
    for line in lines:
        keep, pos = "", 0
        while True:
            m = re.compile(r"\*/").search(line, pos) if inside else _PIECE.search(line, pos)
            if not m:
                keep += "" if inside else line[pos:]
                break
            if inside:
                inside, pos = False, m.end()
            elif m[0] == "//":
                keep += line[pos:m.start()]
                break
            elif m[0] == "/*":
                keep += line[pos:m.start()]
                inside, pos = True, m.end()
            else:
                keep += line[pos:m.end()]
                pos = m.end()
        out.append(keep)
    return out


def code_only(lines: List[str], lang: str) -> List[str]:
    """The same lines without comments and documentation strings."""
    if lang == "py":
        return _python_code(lines)
    if lang in ("js", "php", "c", "cpp", "h", "java", "go"):
        return _block_code(lines)
    return lines
