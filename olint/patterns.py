from __future__ import annotations

from typing import List, Tuple

# ═══════════════════════════════════════════════════════════════
# PATTERN CATALOGUE
# ═══════════════════════════════════════════════════════════════


_PatRaw = Tuple[str, str, str, List[str]]

PATTERNS: List[_PatRaw] = [
    # ── Python ──────────────────────────────────────────────────
    ("eval(",                "CRITICAL", "Arbitrary code execution — attacker controls input",        ["py"]),
    ("exec(",                "CRITICAL", "Arbitrary code execution — same risk as eval()",             ["py"]),
    ("__import__(",          "CRITICAL", "Dynamic import — used in code injection chains",             ["py"]),
    ("compile(",             "HIGH",     "Dynamic code compilation — leads to code injection",         ["py"]),
    ("os.system(",           "HIGH",     "Shell command execution — injection if unsanitised",         ["py", "sh"]),
    ("subprocess.call(",     "HIGH",     "External process execution — same risk as os.system",       ["py"]),
    ("subprocess.Popen(",    "HIGH",     "External process execution — review shell=True usage",      ["py"]),
    ("subprocess.run(",      "HIGH",     "External process execution — review shell=True usage",      ["py"]),
    ("pickle.load(",         "HIGH",     "Insecure deserialization — arbitrary code on load",         ["py"]),
    ("pickle.loads(",        "HIGH",     "Insecure deserialization — arbitrary code on load",         ["py"]),
    ("yaml.load(",           "HIGH",     "Unsafe YAML load — use yaml.safe_load() instead",           ["py"]),
    ("marshal.load(",        "HIGH",     "Insecure deserialization — arbitrary code on load",         ["py"]),
    ("shelve.open(",         "HIGH",     "Shelve uses pickle internally — insecure deserialization",  ["py"]),
    ("open(",                "MEDIUM",   "File I/O — potential path traversal or resource leak",      ["py"]),
    ("tempfile.mktemp(",     "MEDIUM",   "Insecure temp file — race condition (TOCTOU)",              ["py"]),
    ("hashlib.md5(",         "LOW",      "Weak hash MD5 — use SHA-256 or better",                     ["py"]),
    ("hashlib.sha1(",        "LOW",      "Weak hash SHA-1 — deprecated for security use",             ["py"]),
    ("random.random(",       "LOW",      "Insecure RNG — use secrets module for crypto",              ["py"]),
    ("random.randint(",      "LOW",      "Insecure RNG — use secrets.randbelow() for crypto",         ["py"]),
    ("requests.get(",        "INFO",     "External HTTP call — always validate/sanitise URL",         ["py"]),
    ("input(",               "INFO",     "Untrusted user input — must validate/sanitise",             ["py"]),
    ("os.environ.get(",      "INFO",     "Env variable access — ensure secrets are not logged",       ["py"]),

    # ── JavaScript ──────────────────────────────────────────────
    ("eval(",                "CRITICAL", "Arbitrary code execution via eval()",                       ["js"]),
    ("Function(",            "CRITICAL", "Dynamic function creation — same risk as eval()",            ["js"]),
    ("innerHTML",            "HIGH",     "Direct DOM injection — XSS risk",                            ["js"]),
    ("outerHTML",            "HIGH",     "Direct DOM injection — XSS risk",                            ["js"]),
    ("document.write(",      "HIGH",     "Direct document write — XSS risk",                          ["js"]),
    ("dangerouslySetInnerHTML","HIGH",   "React raw HTML injection — XSS risk",                       ["js"]),
    ("postMessage(",         "MEDIUM",   "Cross-origin messaging — validate origin strictly",         ["js"]),
    ("setTimeout(",          "MEDIUM",   "String-based setTimeout — use function instead",            ["js"]),
    ("setInterval(",         "MEDIUM",   "String-based setInterval — use function instead",           ["js"]),
    ("localStorage",         "LOW",      "Sensitive data in localStorage — persists unencrypted",     ["js"]),
    ("sessionStorage",       "LOW",      "Sensitive data in sessionStorage",                          ["js"]),
    ("Math.random()",        "LOW",      "Insecure RNG — use crypto.getRandomValues() instead",       ["js"]),
    ("XMLHttpRequest",       "INFO",     "Manual XHR — review CORS and input handling",               ["js"]),
    ("window.location",      "INFO",     "URL manipulation — validate before redirect",               ["js"]),

    # ── PHP ─────────────────────────────────────────────────────
    ("eval(",                "CRITICAL", "Arbitrary code execution",                                  ["php"]),
    ("assert(",              "CRITICAL", "assert() can execute code in PHP — injection risk",         ["php"]),
    ("system(",              "HIGH",     "Shell command execution — shell injection risk",             ["php"]),
    ("exec(",                "HIGH",     "Shell command execution — command injection",                ["php"]),
    ("shell_exec(",          "HIGH",     "Shell execution — injection risk",                           ["php"]),
    ("passthru(",            "HIGH",     "Shell execution — injection risk",                           ["php"]),
    ("popen(",               "HIGH",     "Shell execution — injection risk",                           ["php"]),
    ("preg_replace(",        "HIGH",     "/e modifier allows code execution",                         ["php"]),
    ("unserialize(",         "HIGH",     "PHP deserialization — object injection attacks",             ["php"]),
    ("$_GET",                "MEDIUM",   "Unvalidated GET input — sanitise before use",               ["php"]),
    ("$_POST",               "MEDIUM",   "Unvalidated POST input — sanitise before use",              ["php"]),
    ("$_REQUEST",            "MEDIUM",   "Unvalidated request data — sanitise before use",            ["php"]),
    ("$_COOKIE",             "MEDIUM",   "Unvalidated cookie data — sanitise before use",             ["php"]),
    ("mysql_query(",         "HIGH",     "Deprecated MySQL API — use PDO/MySQLi prepared statements", ["php"]),
    ("md5(",                 "LOW",      "Weak MD5 hash — use password_hash() for passwords",         ["php"]),
    ("sha1(",                "LOW",      "Weak SHA-1 hash — use password_hash() for passwords",       ["php"]),
    ("rand(",                "LOW",      "Insecure RNG — use random_bytes() for crypto",              ["php"]),
    ("phpinfo(",             "INFO",     "phpinfo() leaks configuration — disable in production",     ["php"]),

    # ── C / C++ ─────────────────────────────────────────────────
    ("gets(",                "CRITICAL", "Buffer overflow — gets() has no bounds check",               ["c", "cpp", "h"]),
    ("strcpy(",              "HIGH",     "Buffer overflow risk — use strncpy() or strlcpy()",         ["c", "cpp", "h"]),
    ("strcat(",              "HIGH",     "Buffer overflow risk — use strncat()",                      ["c", "cpp", "h"]),
    ("sprintf(",             "HIGH",     "Format string / buffer overflow — use snprintf()",          ["c", "cpp", "h"]),
    ("scanf(",               "HIGH",     "Buffer overflow — use field-width specifiers",               ["c", "cpp", "h"]),
    ("system(",              "HIGH",     "Shell command execution — injection risk",                   ["c", "cpp", "h"]),
    ("strncpy(",             "MEDIUM",   "strncpy may leave buffer unterminated — verify null term",  ["c", "cpp", "h"]),
    ("printf(",              "MEDIUM",   "Potential format string vulnerability",                     ["c", "cpp", "h"]),
    ("malloc(",              "MEDIUM",   "Manual memory — check return value for NULL",               ["c", "cpp", "h"]),
    ("calloc(",              "MEDIUM",   "Manual memory — check return value for NULL",               ["c", "cpp", "h"]),
    ("realloc(",             "MEDIUM",   "Manual memory — check return value; old ptr may leak",      ["c", "cpp", "h"]),
    ("free(",                "MEDIUM",   "Manual free — ensure no use-after-free / double-free",      ["c", "cpp", "h"]),
    ("memcpy(",              "MEDIUM",   "Memory copy — verify bounds to avoid overflow",             ["c", "cpp", "h"]),
    ("memmove(",             "MEDIUM",   "Memory move — verify source/dest bounds",                   ["c", "cpp", "h"]),
    ("rand(",                "LOW",      "Insecure PRNG — use /dev/urandom or getrandom()",           ["c", "cpp", "h"]),
    ("atoi(",                "LOW",      "atoi() has no error checking — use strtol()",               ["c", "cpp", "h"]),

    # ── Bash / Shell ────────────────────────────────────────────
    ("eval ",                "CRITICAL", "Shell eval — arbitrary command execution",                   ["sh", "bash"]),
    ("curl | bash",          "CRITICAL", "Remote code execution via pipe to bash",                    ["sh", "bash"]),
    ("wget | bash",          "CRITICAL", "Remote code execution via pipe to bash",                    ["sh", "bash"]),
    ("curl -s",              "HIGH",     "Silent curl — review for pipe-to-shell patterns",           ["sh", "bash"]),
    ("sudo ",                "HIGH",     "Privilege escalation — review sudo usage",                  ["sh", "bash"]),
    ("chmod 777",            "HIGH",     "World-writable permissions — dangerous",                    ["sh", "bash"]),
    ("chmod 666",            "MEDIUM",   "World-readable/writable — review permissions",              ["sh", "bash"]),
    ("rm -rf",               "MEDIUM",   "Destructive removal — verify path before use",              ["sh", "bash"]),
    ("mktemp",               "MEDIUM",   "Temp file — verify secure usage",                           ["sh", "bash"]),
    ("$IFS",                 "MEDIUM",   "IFS manipulation — can affect word splitting attacks",      ["sh", "bash"]),
    ("base64 -d",            "INFO",     "Base64 decode — common obfuscation technique",              ["sh", "bash"]),
    ("source ",              "INFO",     "Sourcing external file — validate origin",                  ["sh", "bash"]),
    (". /",                  "INFO",     "Dot-sourcing external file — validate origin",              ["sh", "bash"]),

    # ── Java ────────────────────────────────────────────────────
    ("Runtime.exec(",        "HIGH",     "Shell execution — command injection risk",                  ["java"]),
    ("ProcessBuilder(",      "HIGH",     "Process execution — review input sanitisation",             ["java"]),
    ("ObjectInputStream(",   "HIGH",     "Java deserialization — gadget chain attacks",               ["java"]),
    ("Statement.execute(",   "HIGH",     "SQL query — use PreparedStatement to prevent SQLi",         ["java"]),
    ("XMLDecoder(",          "HIGH",     "XMLDecoder deserialization — RCE risk",                     ["java"]),
    ("ScriptEngine(",        "HIGH",     "ScriptEngine executes code — injection risk",               ["java"]),
    ("MessageDigest.getInstance(\"MD5\")",  "LOW", "Weak MD5 — use SHA-256 minimum",                 ["java"]),
    ("MessageDigest.getInstance(\"SHA-1\")","LOW", "Weak SHA-1 — use SHA-256 minimum",               ["java"]),
    ("new Random(",          "LOW",      "Insecure PRNG — use SecureRandom for crypto",              ["java"]),
    ("printStackTrace(",     "INFO",     "Stack trace in output — info disclosure risk",              ["java"]),
    ("System.out.println(",  "INFO",     "Console output in production — remove debug logs",         ["java"]),

    # ── SQL Injection ────────────────────────────────────────────
    ("SELECT * FROM",        "HIGH",     "Raw SQL SELECT — use parameterised queries",               ["py", "php", "java", "js"]),
    ("INSERT INTO",          "HIGH",     "Raw SQL INSERT — use parameterised queries",               ["py", "php", "java", "js"]),
    ("DELETE FROM",          "HIGH",     "Raw SQL DELETE — use parameterised queries",               ["py", "php", "java", "js"]),
    ("DROP TABLE",           "CRITICAL", "Raw SQL DROP — destructive DDL with injection risk",       ["py", "php", "java", "js"]),
    ("UPDATE ",              "MEDIUM",   "Raw SQL UPDATE — verify input is sanitised",               ["py", "php", "java", "js"]),
    ("WHERE ",               "MEDIUM",   "Raw SQL WHERE — confirm no string concat with input",      ["py", "php", "java", "js"]),
    ("execute(f",            "CRITICAL", "f-string in SQL execute() — direct SQLi risk",             ["py"]),
    ("execute(",             "HIGH",     "String SQL in execute() — use parameterised queries",      ["py"]),
    ("%s\" +",               "HIGH",     "String concat in SQL — injection risk",                    ["py", "php"]),
    ("CONCAT(",              "MEDIUM",   "SQL CONCAT — review for injection via user input",         ["php", "java"]),
    ("UNION SELECT",         "HIGH",     "UNION-based SQL injection pattern",                        ["py", "php", "java", "js"]),

    # ── SSRF ────────────────────────────────────────────────────
    ("requests.get(url",     "HIGH",     "SSRF risk — URL from user input, validate scheme/host",   ["py"]),
    ("requests.post(url",    "HIGH",     "SSRF risk — POST to user-controlled URL",                 ["py"]),
    ("urllib.request.urlopen(","HIGH",   "SSRF risk — validate URL before opening",                 ["py"]),
    ("file_get_contents(",   "HIGH",     "SSRF/LFI risk — sanitise URL/path before use",            ["php"]),
    ("curl_exec(",           "HIGH",     "SSRF risk — validate URL passed to curl",                  ["php"]),
    ("fetch(",               "MEDIUM",   "SSRF/CSRF risk — validate URL origin",                    ["js"]),
    ("http.Get(",            "HIGH",     "SSRF risk — validate URL before request",                  ["go"]),

    # ── XXE ─────────────────────────────────────────────────────
    ("xml.etree.ElementTree.parse(","HIGH","XXE risk — disable external entities",                   ["py"]),
    ("lxml.etree.parse(",    "HIGH",     "XXE risk — use resolve_entities=False",                   ["py"]),
    ("simplexml_load_string(","HIGH",    "XXE risk — disable libxml external entities",             ["php"]),
    ("DocumentBuilder",      "HIGH",     "XXE risk — setFeature DISALLOW_DOCTYPE_DECL",             ["java"]),

    # ── SSTI ─────────────────────────────────────────────────────
    ("render_template_string(","CRITICAL","SSTI — never pass user input to Jinja2 string",          ["py"]),
    ("Template(",            "HIGH",     "SSTI risk — avoid rendering user-controlled strings",     ["py", "js"]),
    ("pystache.render(",     "HIGH",     "SSTI via Mustache — validate template source",            ["py"]),

    # ── Hardcoded Secrets ────────────────────────────────────────
    ("password =",           "HIGH",     "Hardcoded password — use env vars or vault",              ["py", "php", "java", "js"]),
    ("password=",            "HIGH",     "Hardcoded password — use env vars or vault",              ["py", "php", "java", "js"]),
    ("secret =",             "HIGH",     "Hardcoded secret — move to environment variable",         ["py", "php", "java", "js"]),
    ("secret=",              "HIGH",     "Hardcoded secret — move to environment variable",         ["py", "php", "java", "js"]),
    ("api_key =",            "HIGH",     "Hardcoded API key — use env vars",                        ["py", "js"]),
    ("api_key=",             "HIGH",     "Hardcoded API key — use env vars",                        ["py", "js"]),
    ("TOKEN =",              "HIGH",     "Hardcoded token — use environment variable",              ["py", "js", "php"]),
    ("TOKEN=",               "HIGH",     "Hardcoded token — use environment variable",              ["py", "js", "php"]),
    ("AWS_SECRET",           "CRITICAL", "Hardcoded AWS secret key — rotate immediately",           ["py", "js", "sh", "bash"]),
    ("-----BEGIN RSA",       "CRITICAL", "Private RSA key in source — remove immediately",          ["py", "js", "php", "java"]),
    ("-----BEGIN EC",        "CRITICAL", "Private EC key in source — remove immediately",           ["py", "js", "php", "java"]),
    ("-----BEGIN OPENSSH",   "CRITICAL", "Private SSH key in source — remove immediately",          ["py", "js", "php", "java"]),
    ("DB_PASSWORD",          "MEDIUM",   "DB password reference — ensure not hardcoded",            ["py", "php", "js"]),
    ("PRIVATE_KEY",          "HIGH",     "Private key reference — ensure not hardcoded",            ["py", "php", "js", "java"]),

    # ── Go ───────────────────────────────────────────────────────
    ("exec.Command(",        "HIGH",     "Shell execution — command injection risk",                ["go"]),
    ("os.Open(",             "MEDIUM",   "File open — check path traversal",                        ["go"]),
    ("sql.Open(",            "MEDIUM",   "DB open — ensure using parameterised queries",            ["go"]),
    ("fmt.Sprintf(",         "HIGH",     "SQL via Sprintf — use db.Query with params",              ["go"]),
    ("crypto/md5",           "LOW",      "Weak MD5 — use crypto/sha256 or stronger",               ["go"]),
    ("math/rand",            "LOW",      "Insecure PRNG — use crypto/rand for secrets",            ["go"]),
    ("ioutil.ReadFile(",     "MEDIUM",   "File read — validate path input",                         ["go"]),

    # ── Ruby ─────────────────────────────────────────────────────
    ("eval(",                "CRITICAL", "Arbitrary code execution",                                ["rb"]),
    ("system(",              "HIGH",     "Shell execution — injection risk",                        ["rb"]),
    ("`",                    "HIGH",     "Backtick shell execution — injection risk",               ["rb"]),
    ("send(",                "HIGH",     "Dynamic method dispatch — object injection risk",         ["rb"]),
    ("Marshal.load(",        "HIGH",     "Insecure deserialization — RCE risk",                    ["rb"]),
    ("params[",              "MEDIUM",   "Rails params — validate/sanitise before use",             ["rb"]),
    ("render inline",        "HIGH",     "ERB inline render — SSTI if user-controlled",            ["rb"]),
    ("MD5.hexdigest(",       "LOW",      "Weak MD5 — use SHA256 or bcrypt",                        ["rb"]),
    ("rand(",                "LOW",      "Insecure PRNG — use SecureRandom",                       ["rb"]),

    # ── Cryptography / TLS ──────────────────────────────────────
    ("ssl.CERT_NONE",        "CRITICAL", "TLS verification disabled — MITM risk",                  ["py"]),
    ("verify=False",         "HIGH",     "TLS/SSL verification disabled — MITM risk",              ["py"]),
    ("TLSv1",                "HIGH",     "Deprecated TLS 1.0 — use TLS 1.2+ or TLS 1.3",          ["py", "java"]),
    ("SSLv3",                "CRITICAL", "SSLv3 deprecated — POODLE vulnerability",                ["py", "java"]),
    ("DES",                  "HIGH",     "DES is broken — use AES-256",                            ["py", "java", "c", "cpp"]),
    ("RC4",                  "HIGH",     "RC4 is broken — use AES-GCM",                            ["py", "java"]),
]


# ═══════════════════════════════════════════════════════════════
#   LANGUAGE DETECTION
# ═══════════════════════════════════════════════════════════════
