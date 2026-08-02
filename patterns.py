"""
Security vulnerability patterns for code review.

Each pattern consists of:
- A compiled regex for fast matching
- A Finding factory function that annotates the match with metadata
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional


@dataclass
class Finding:
    pattern_name: str
    severity: str          # "HIGH" | "MEDIUM" | "LOW"
    file_path: str
    line_number: int       # actual file line number
    diff_position: int     # position within unified diff hunk (for GitHub API)
    line_content: str
    description: str
    recommendation: str
    cwe_id: str


# ---------------------------------------------------------------------------
# 1. SQL Injection (CWE-89)
# ---------------------------------------------------------------------------
_SQL_INJECT_RE = re.compile(
    r'(?:'
    r'(?:execute|query|cursor\.execute)\s*\(\s*f["\']'  # f-string in execute()
    r'|(?:execute|query|cursor\.execute)\s*\(\s*["\'][^"\']*["\'\s]*\+\s*\w'  # concat +var
    r'|(?:SELECT|INSERT|UPDATE|DELETE|DROP|CREATE)\b.*\{[^}]+\}'  # f-string interpolation
    r'|(?:SELECT|INSERT|UPDATE|DELETE|DROP|CREATE)\b.*\"\s*\+\s*\w'  # string concat
    r')',
    re.IGNORECASE,
)


def check_sql_injection(file_path: str, line_num: int, diff_pos: int, line: str) -> Optional[Finding]:
    if _SQL_INJECT_RE.search(line):
        return Finding(
            pattern_name="SQL_INJECTION",
            severity="HIGH",
            file_path=file_path,
            line_number=line_num,
            diff_position=diff_pos,
            line_content=line.strip(),
            description="User-controlled data appears to be interpolated directly into a SQL query, enabling SQL injection attacks.",
            recommendation="Use parameterized queries or prepared statements. Never concatenate user input into SQL strings.",
            cwe_id="CWE-89",
        )
    return None


# ---------------------------------------------------------------------------
# 2. Hardcoded Secrets (CWE-798)
# ---------------------------------------------------------------------------
_SECRET_RE = re.compile(
    r'(?i)(?:password|passwd|secret|api[_\-]?key|auth[_\-]?token|access[_\-]?token|private[_\-]?key)\s*=\s*["\'][^"\']{6,}["\']',
)
_SECRET_EXCLUDE_RE = re.compile(
    r'(?i)(?:os\.environ|getenv|config\[|settings\.|environ\.get|placeholder|example|changeme|your_|<[^>]+>)',
)


def check_hardcoded_secret(file_path: str, line_num: int, diff_pos: int, line: str) -> Optional[Finding]:
    if _SECRET_RE.search(line) and not _SECRET_EXCLUDE_RE.search(line):
        return Finding(
            pattern_name="HARDCODED_SECRET",
            severity="HIGH",
            file_path=file_path,
            line_number=line_num,
            diff_position=diff_pos,
            line_content=line.strip(),
            description="A secret, password, or API key appears to be hardcoded in source code.",
            recommendation="Store secrets in environment variables or a secrets manager. Use os.environ.get() or a vault integration.",
            cwe_id="CWE-798",
        )
    return None


# ---------------------------------------------------------------------------
# 3. Path Traversal (CWE-22)
# ---------------------------------------------------------------------------
_PATH_TRAVERSAL_RE = re.compile(
    r'(?:'
    r'open\s*\(\s*(?:request|params|args|input|user)'  # open(user_input)
    r'|os\.path\.join\s*\(\s*[^,]+,\s*(?:request|params|args|input|user)'  # os.path.join with user input
    r'|os\.path\.\w+\s*\(\s*(?:request|params|args|input|user)'  # other os.path with user input
    r'|["\']\.\./'  # literal ../
    r')',
    re.IGNORECASE,
)


def check_path_traversal(file_path: str, line_num: int, diff_pos: int, line: str) -> Optional[Finding]:
    if _PATH_TRAVERSAL_RE.search(line):
        return Finding(
            pattern_name="PATH_TRAVERSAL",
            severity="MEDIUM",
            file_path=file_path,
            line_number=line_num,
            diff_position=diff_pos,
            line_content=line.strip(),
            description="User-supplied path component used in file operations without sanitisation, potentially allowing path traversal.",
            recommendation="Use os.path.realpath() and verify the resolved path starts with the expected base directory. Reject paths containing '..'.",
            cwe_id="CWE-22",
        )
    return None


# ---------------------------------------------------------------------------
# 4. Command Injection (CWE-78)
# ---------------------------------------------------------------------------
_CMD_INJECT_RE = re.compile(
    r'(?:'
    r'subprocess\.[a-z_]+\s*\([^)]*shell\s*=\s*True'  # subprocess with shell=True
    r'|os\.system\s*\('  # os.system()
    r'|os\.popen\s*\('   # os.popen()
    r'|eval\s*\(\s*(?![\"\'])'  # eval(non-literal)
    r'|exec\s*\(\s*(?![\"\'])'  # exec(non-literal)
    r')',
    re.IGNORECASE,
)


def check_command_injection(file_path: str, line_num: int, diff_pos: int, line: str) -> Optional[Finding]:
    if _CMD_INJECT_RE.search(line):
        return Finding(
            pattern_name="COMMAND_INJECTION",
            severity="HIGH",
            file_path=file_path,
            line_number=line_num,
            diff_position=diff_pos,
            line_content=line.strip(),
            description="Code executes shell commands or evaluates code that may include user-controlled data, enabling command injection.",
            recommendation="Use subprocess with a list of arguments (never shell=True). Avoid os.system()/os.popen(). Never pass user input to eval() or exec().",
            cwe_id="CWE-78",
        )
    return None


# ---------------------------------------------------------------------------
# 5. SSRF — Server-Side Request Forgery (CWE-918)
# ---------------------------------------------------------------------------
_SSRF_RE = re.compile(
    r'(?:'
    r'requests\.[a-z]+\s*\(\s*(?:request|params|args|user|input|url)'  # requests.get(user_url)
    r'|urllib\.[a-z.]+\s*\(\s*(?:request|params|args|user|input|url)'  # urllib with user input
    r'|httpx\.[a-z]+\s*\(\s*(?:request|params|args|user|input|url)'  # httpx with user input
    r')',
    re.IGNORECASE,
)


def check_ssrf(file_path: str, line_num: int, diff_pos: int, line: str) -> Optional[Finding]:
    if _SSRF_RE.search(line):
        return Finding(
            pattern_name="SSRF",
            severity="MEDIUM",
            file_path=file_path,
            line_number=line_num,
            diff_position=diff_pos,
            line_content=line.strip(),
            description="An HTTP request is made to a URL that may be user-controlled, enabling Server-Side Request Forgery.",
            recommendation="Validate and allowlist target URLs/hosts. Block requests to private IP ranges (RFC 1918) and localhost.",
            cwe_id="CWE-918",
        )
    return None


# ---------------------------------------------------------------------------
# 6. Insecure Deserialization (CWE-502)
# ---------------------------------------------------------------------------
_DESERIAL_RE = re.compile(
    r'(?:'
    r'pickle\.loads?\s*\('  # pickle.load / pickle.loads
    r'|cPickle\.loads?\s*\('  # cPickle
    r'|yaml\.load\s*\([^)]*\)'  # yaml.load without SafeLoader
    r'|marshal\.loads?\s*\('  # marshal
    r'|jsonpickle\.decode\s*\('  # jsonpickle
    r')',
)
_SAFE_YAML_RE = re.compile(r'Loader\s*=\s*(?:yaml\.SafeLoader|SafeLoader)')


def check_insecure_deserialization(file_path: str, line_num: int, diff_pos: int, line: str) -> Optional[Finding]:
    if _DESERIAL_RE.search(line):
        # yaml.load with SafeLoader is acceptable
        if 'yaml.load' in line and _SAFE_YAML_RE.search(line):
            return None
        return Finding(
            pattern_name="INSECURE_DESERIALIZATION",
            severity="HIGH",
            file_path=file_path,
            line_number=line_num,
            diff_position=diff_pos,
            line_content=line.strip(),
            description="Deserializing untrusted data with pickle, yaml.load, or marshal can lead to arbitrary code execution.",
            recommendation="Replace pickle with json for data exchange. Use yaml.safe_load() instead of yaml.load(). Never deserialize untrusted data.",
            cwe_id="CWE-502",
        )
    return None


# ---------------------------------------------------------------------------
# 7. Cross-Site Scripting — XSS (CWE-79)
# ---------------------------------------------------------------------------
_XSS_RE = re.compile(
    r'(?:'
    r'innerHTML\s*=(?!\s*["\'][^"\']*["\'])'  # innerHTML = non-literal
    r'|outerHTML\s*=(?!\s*["\'][^"\']*["\'])'
    r'|document\.write\s*\('
    r'|dangerouslySetInnerHTML\s*=\s*\{'  # React
    r'|v-html\s*=\s*["\']'  # Vue
    r'|Markup\s*\(\s*(?![\"\'])'  # Flask Markup(variable)
    r')',
    re.IGNORECASE,
)


def check_xss(file_path: str, line_num: int, diff_pos: int, line: str) -> Optional[Finding]:
    if _XSS_RE.search(line):
        return Finding(
            pattern_name="XSS",
            severity="MEDIUM",
            file_path=file_path,
            line_number=line_num,
            diff_position=diff_pos,
            line_content=line.strip(),
            description="User-controlled data may be rendered as unescaped HTML, enabling Cross-Site Scripting attacks.",
            recommendation="Use textContent instead of innerHTML. Sanitise HTML with DOMPurify before rendering. In React, avoid dangerouslySetInnerHTML.",
            cwe_id="CWE-79",
        )
    return None


# ---------------------------------------------------------------------------
# 8. Weak Cryptography (CWE-327)
# ---------------------------------------------------------------------------
_WEAK_CRYPTO_RE = re.compile(
    r'(?:'
    r'hashlib\.(?:md5|sha1)\s*\('  # MD5/SHA1 hash
    r'|Crypto\.Cipher\.(?:DES|RC4|ARC4|Blowfish)\s*\.'  # weak ciphers
    r'|algorithms\.(?:MD5|SHA1)\s*\('  # cryptography library weak algos
    r'|"(?:DES|RC4|MD5|SHA1|SHA-1)"\s*(?:,|\))'  # string references to weak algos
    r')',
    re.IGNORECASE,
)


def check_weak_crypto(file_path: str, line_num: int, diff_pos: int, line: str) -> Optional[Finding]:
    if _WEAK_CRYPTO_RE.search(line):
        return Finding(
            pattern_name="WEAK_CRYPTO",
            severity="LOW",
            file_path=file_path,
            line_number=line_num,
            diff_position=diff_pos,
            line_content=line.strip(),
            description="Use of a cryptographically weak algorithm (MD5, SHA-1, DES, RC4) detected.",
            recommendation="Use SHA-256 or SHA-3 for hashing. Use AES-256-GCM for encryption. For passwords, use bcrypt, scrypt, or Argon2.",
            cwe_id="CWE-327",
        )
    return None


# ---------------------------------------------------------------------------
# 9. Insecure Randomness (CWE-330)
# ---------------------------------------------------------------------------
_INSECURE_RANDOM_RE = re.compile(
    r'random\.(?:random|randint|randrange|choice|choices|shuffle|sample)\s*\(',
)
_SECURITY_CONTEXT_RE = re.compile(
    r'(?i)(?:token|secret|key|password|salt|nonce|otp|csrf|session|auth)',
)


def check_insecure_random(file_path: str, line_num: int, diff_pos: int, line: str) -> Optional[Finding]:
    if _INSECURE_RANDOM_RE.search(line) and _SECURITY_CONTEXT_RE.search(line):
        return Finding(
            pattern_name="INSECURE_RANDOM",
            severity="LOW",
            file_path=file_path,
            line_number=line_num,
            diff_position=diff_pos,
            line_content=line.strip(),
            description="The non-cryptographic `random` module is used in a security-sensitive context (tokens, passwords, secrets).",
            recommendation="Use secrets.token_bytes(), secrets.token_hex(), or secrets.token_urlsafe() for security-sensitive random values.",
            cwe_id="CWE-330",
        )
    return None


# ---------------------------------------------------------------------------
# 10. Open Redirect (CWE-601)
# ---------------------------------------------------------------------------
_OPEN_REDIRECT_RE = re.compile(
    r'(?:'
    r'redirect\s*\(\s*(?:request\.|params\[|args\[|form\[|input)'  # redirect(request.args...)
    r'|HttpResponseRedirect\s*\(\s*(?:request\.|params\[)'  # Django
    r'|return\s+redirect\s*\(\s*\w+(?:\.args|\.form|\.params)'
    r')',
    re.IGNORECASE,
)


def check_open_redirect(file_path: str, line_num: int, diff_pos: int, line: str) -> Optional[Finding]:
    if _OPEN_REDIRECT_RE.search(line):
        return Finding(
            pattern_name="OPEN_REDIRECT",
            severity="LOW",
            file_path=file_path,
            line_number=line_num,
            diff_position=diff_pos,
            line_content=line.strip(),
            description="A redirect URL is derived from user-controlled input without validation, enabling open redirect attacks.",
            recommendation="Validate redirect URLs against an allowlist of trusted domains. Use url_is_safe() or equivalent before redirecting.",
            cwe_id="CWE-601",
        )
    return None


# ---------------------------------------------------------------------------
# 11. XXE Injection (CWE-611)
# ---------------------------------------------------------------------------
_XXE_RE = re.compile(
    r'(?:'
    r'xml\.etree\.ElementTree\.(?:parse|fromstring|XML)\s*\('  # stdlib ET
    r'|lxml\.etree\.(?:parse|fromstring|XML)\s*\('  # lxml
    r'|etree\.(?:parse|fromstring|XML)\s*\('  # either
    r')',
    re.IGNORECASE,
)
_XXE_SAFE_RE = re.compile(
    r'(?:resolve_entities\s*=\s*False|XMLParser.*resolve_entities|defusedxml)',
)


def check_xxe_injection(file_path: str, line_num: int, diff_pos: int, line: str) -> Optional[Finding]:
    if _XXE_RE.search(line) and not _XXE_SAFE_RE.search(line):
        return Finding(
            pattern_name="XXE_INJECTION",
            severity="MEDIUM",
            file_path=file_path,
            line_number=line_num,
            diff_position=diff_pos,
            line_content=line.strip(),
            description="XML parsing without disabling external entities can lead to XXE (XML External Entity) attacks.",
            recommendation="Use defusedxml library instead of stdlib xml. If using lxml, set resolve_entities=False on the XMLParser.",
            cwe_id="CWE-611",
        )
    return None


# ---------------------------------------------------------------------------
# 12. LDAP Injection (CWE-90)
# ---------------------------------------------------------------------------
_LDAP_INJECT_RE = re.compile(
    r'(?:'
    r'ldap[^.]*\.search[_ex]*\s*\([^)]*(?:\+\s*\w|\{[^}]+\})'  # ldap search with concat/fstring
    r'|filter_str\s*=\s*[^"\']\w*\s*\+'  # filter_str = var +
    r'|["\'](?:cn|uid|ou|dc|mail)\s*=["\'][^"\']*\+\s*\w'  # LDAP attribute concat (space before =)
    r'|["\'](?:\(&\(cn=|uid=|ou=|dc=)["\'][^"\']*\+\s*\w'  # compound LDAP filter concat
    r'|["\'][^"\']*["\'\)]\s*\+\s*\w+\s*\+\s*["\'][^"\']*["\']'  # "str" + var + "str" (generic concat)
    r')',
    re.IGNORECASE,
)


def check_ldap_injection(file_path: str, line_num: int, diff_pos: int, line: str) -> Optional[Finding]:
    if _LDAP_INJECT_RE.search(line):
        return Finding(
            pattern_name="LDAP_INJECTION",
            severity="MEDIUM",
            file_path=file_path,
            line_number=line_num,
            diff_position=diff_pos,
            line_content=line.strip(),
            description="User-controlled data concatenated into an LDAP filter string enables LDAP injection attacks.",
            recommendation="Use ldap3's safe_dn()/escape_filter_chars() to sanitise user input before building LDAP filter strings.",
            cwe_id="CWE-90",
        )
    return None


# Ordered list of all detector functions
ALL_DETECTORS = [
    check_sql_injection,
    check_hardcoded_secret,
    check_path_traversal,
    check_command_injection,
    check_ssrf,
    check_insecure_deserialization,
    check_xss,
    check_weak_crypto,
    check_insecure_random,
    check_open_redirect,
    check_xxe_injection,
    check_ldap_injection,
]

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
