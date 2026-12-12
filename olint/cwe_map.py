from __future__ import annotations

from typing import Dict

# ═══════════════════════════════════════════════════════════════
# CWE MAP
# ═══════════════════════════════════════════════════════════════


_CWE_MAP: Dict[str, str] = {
    "eval(": "CWE-95", "exec(": "CWE-95", "os.system(": "CWE-78",
    "subprocess.call(": "CWE-78", "subprocess.Popen(": "CWE-78",
    "subprocess.run(": "CWE-78", "pickle.load(": "CWE-502",
    "pickle.loads(": "CWE-502", "yaml.load(": "CWE-502",
    "gets(": "CWE-120", "strcpy(": "CWE-120", "sprintf(": "CWE-134",
    "innerHTML": "CWE-79", "document.write(": "CWE-79",
    "password =": "CWE-798", "api_key =": "CWE-798",
    "verify=False": "CWE-295", "ssl.CERT_NONE": "CWE-295",
    "DROP TABLE": "CWE-89", "execute(f": "CWE-89",
    "render_template_string(": "CWE-94",
}

def _cwe_for(pattern: str) -> str:
    return _CWE_MAP.get(pattern, "")
