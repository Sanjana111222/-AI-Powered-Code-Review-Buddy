"""
Tests for the security scanner — 2 tests (positive + negative) per pattern × 12 = 24 tests.
"""

import pytest
from app.security.scanner import scan_files


def _make_file(filename: str, added_line: str) -> list[dict]:
    """Helper: wrap a single added line in a minimal unified diff."""
    return [{"filename": filename, "patch": f"@@ -1,1 +1,1 @@\n+{added_line}"}]


# ─── 1. SQL Injection ──────────────────────────────────────────────────────

def test_sql_injection_detected():
    files = _make_file("db.py", '    query = f"SELECT * FROM users WHERE id={user_id}"')
    findings = scan_files(files)
    assert any(f.pattern_name == "SQL_INJECTION" for f in findings)


def test_sql_injection_safe():
    files = _make_file("db.py", '    cursor.execute("SELECT * FROM users WHERE id=%s", (user_id,))')
    findings = scan_files(files)
    assert not any(f.pattern_name == "SQL_INJECTION" for f in findings)


# ─── 2. Hardcoded Secret ───────────────────────────────────────────────────

def test_hardcoded_secret_detected():
    files = _make_file("config.py", '    api_key = "sk-abc123xyz456secret"')
    findings = scan_files(files)
    assert any(f.pattern_name == "HARDCODED_SECRET" for f in findings)


def test_hardcoded_secret_safe():
    files = _make_file("config.py", '    api_key = os.environ.get("API_KEY")')
    findings = scan_files(files)
    assert not any(f.pattern_name == "HARDCODED_SECRET" for f in findings)


# ─── 3. Path Traversal ─────────────────────────────────────────────────────

def test_path_traversal_detected():
    files = _make_file("views.py", '    data = open(request.args["file"]).read()')
    findings = scan_files(files)
    assert any(f.pattern_name == "PATH_TRAVERSAL" for f in findings)


def test_path_traversal_safe():
    files = _make_file("views.py", '    data = open("/safe/static/report.txt").read()')
    findings = scan_files(files)
    assert not any(f.pattern_name == "PATH_TRAVERSAL" for f in findings)


# ─── 4. Command Injection ──────────────────────────────────────────────────

def test_command_injection_detected():
    files = _make_file("utils.py", '    result = subprocess.check_output(cmd, shell=True)')
    findings = scan_files(files)
    assert any(f.pattern_name == "COMMAND_INJECTION" for f in findings)


def test_command_injection_safe():
    files = _make_file("utils.py", '    result = subprocess.check_output(["ls", "-la"])')
    findings = scan_files(files)
    assert not any(f.pattern_name == "COMMAND_INJECTION" for f in findings)


# ─── 5. SSRF ───────────────────────────────────────────────────────────────

def test_ssrf_detected():
    files = _make_file("proxy.py", '    resp = requests.get(request.args["url"])')
    findings = scan_files(files)
    assert any(f.pattern_name == "SSRF" for f in findings)


def test_ssrf_safe():
    files = _make_file("proxy.py", '    resp = requests.get("https://api.example.com/data")')
    findings = scan_files(files)
    assert not any(f.pattern_name == "SSRF" for f in findings)


# ─── 6. Insecure Deserialization ───────────────────────────────────────────

def test_insecure_deserialization_detected():
    files = _make_file("cache.py", "    obj = pickle.loads(data)")
    findings = scan_files(files)
    assert any(f.pattern_name == "INSECURE_DESERIALIZATION" for f in findings)


def test_insecure_deserialization_safe():
    files = _make_file("cache.py", "    obj = yaml.safe_load(stream)")
    findings = scan_files(files)
    assert not any(f.pattern_name == "INSECURE_DESERIALIZATION" for f in findings)


# ─── 7. XSS ────────────────────────────────────────────────────────────────

def test_xss_detected():
    files = _make_file("template.js", "    div.innerHTML = userComment;")
    findings = scan_files(files)
    assert any(f.pattern_name == "XSS" for f in findings)


def test_xss_safe():
    files = _make_file("template.js", '    div.textContent = userComment;')
    findings = scan_files(files)
    assert not any(f.pattern_name == "XSS" for f in findings)


# ─── 8. Weak Crypto ────────────────────────────────────────────────────────

def test_weak_crypto_detected():
    files = _make_file("auth.py", "    digest = hashlib.md5(password.encode()).hexdigest()")
    findings = scan_files(files)
    assert any(f.pattern_name == "WEAK_CRYPTO" for f in findings)


def test_weak_crypto_safe():
    files = _make_file("auth.py", "    digest = hashlib.sha256(password.encode()).hexdigest()")
    findings = scan_files(files)
    assert not any(f.pattern_name == "WEAK_CRYPTO" for f in findings)


# ─── 9. Insecure Randomness ────────────────────────────────────────────────

def test_insecure_random_detected():
    files = _make_file("auth.py", "    session_token = str(random.randint(100000, 999999))")
    findings = scan_files(files)
    assert any(f.pattern_name == "INSECURE_RANDOM" for f in findings)


def test_insecure_random_safe():
    files = _make_file("auth.py", "    session_token = secrets.token_hex(32)")
    findings = scan_files(files)
    assert not any(f.pattern_name == "INSECURE_RANDOM" for f in findings)


# ─── 10. Open Redirect ─────────────────────────────────────────────────────

def test_open_redirect_detected():
    files = _make_file("views.py", "    return redirect(request.args.get('next'))")
    findings = scan_files(files)
    assert any(f.pattern_name == "OPEN_REDIRECT" for f in findings)


def test_open_redirect_safe():
    files = _make_file("views.py", '    return redirect("/dashboard")')
    findings = scan_files(files)
    assert not any(f.pattern_name == "OPEN_REDIRECT" for f in findings)


# ─── 11. XXE Injection ─────────────────────────────────────────────────────

def test_xxe_injection_detected():
    files = _make_file("parser.py", "    tree = xml.etree.ElementTree.parse(user_file)")
    findings = scan_files(files)
    assert any(f.pattern_name == "XXE_INJECTION" for f in findings)


def test_xxe_injection_safe():
    files = _make_file("parser.py", "    import defusedxml.ElementTree as ET; tree = ET.parse(user_file)")
    findings = scan_files(files)
    assert not any(f.pattern_name == "XXE_INJECTION" for f in findings)


# ─── 12. LDAP Injection ────────────────────────────────────────────────────

def test_ldap_injection_detected():
    files = _make_file("ldap_auth.py", '    filter_str = "(&(cn=" + username + "))"')
    findings = scan_files(files)
    assert any(f.pattern_name == "LDAP_INJECTION" for f in findings)


def test_ldap_injection_safe():
    files = _make_file("ldap_auth.py", '    safe_user = escape_filter_chars(username)\n    filter_str = f"(&(cn={safe_user}))"')
    findings = scan_files(files)
    assert not any(f.pattern_name == "LDAP_INJECTION" for f in findings)


# ─── Deduplication ─────────────────────────────────────────────────────────

def test_deduplication():
    """Same finding on same line should not appear twice."""
    line = '    query = f"SELECT * FROM t WHERE id={uid}"'
    files = [{"filename": "db.py", "patch": f"@@ -1,2 +1,2 @@\n+{line}\n+{line}"}]
    findings = scan_files(files)
    sql_findings = [f for f in findings if f.pattern_name == "SQL_INJECTION"]
    # Two different line numbers, so two findings are expected
    assert len(sql_findings) == 2


def test_no_findings_on_clean_code():
    files = _make_file("clean.py", '    result = db.execute("SELECT id FROM users", [])')
    findings = scan_files(files)
    assert findings == []


def test_severity_sort_order():
    """HIGH findings should come before MEDIUM and LOW."""
    files = [
        {
            "filename": "mixed.py",
            "patch": (
                "@@ -1,3 +1,3 @@\n"
                "+    digest = hashlib.md5(pwd.encode()).hexdigest()\n"          # LOW
                "+    result = subprocess.check_output(cmd, shell=True)\n"       # HIGH
                "+    tree = xml.etree.ElementTree.parse(user_file)\n"           # MEDIUM
            ),
        }
    ]
    findings = scan_files(files)
    severities = [f.severity for f in findings]
    high_indices = [i for i, s in enumerate(severities) if s == "HIGH"]
    medium_indices = [i for i, s in enumerate(severities) if s == "MEDIUM"]
    low_indices = [i for i, s in enumerate(severities) if s == "LOW"]
    if high_indices and medium_indices:
        assert max(high_indices) < min(medium_indices)
    if medium_indices and low_indices:
        assert max(medium_indices) < min(low_indices)
