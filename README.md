# AI-Powered Code Review Buddy

An automated PR security review bot using **LangChain agents**, **Claude (Anthropic)**, **FAISS vector embeddings**, and the **GitHub REST API**.

Automatically reviews every pull request for security vulnerabilities, posts inline comments, and learns from historical findings to personalise suggestions over time.

---

## Features

- **12 security vulnerability detectors** (static analysis via regex): SQL Injection, Hardcoded Secrets, Path Traversal, Command Injection, SSRF, Insecure Deserialization, XSS, Weak Crypto, Insecure Randomness, Open Redirect, XXE Injection, LDAP Injection
- **LangChain tool-calling agent** backed by `claude-sonnet-5` — orchestrates fetch → scan → enrich → post in a single agentic loop
- **FAISS feedback-learning loop** — embeds past findings with `sentence-transformers/all-MiniLM-L6-v2` (local, no API key) and injects similarity context into comments to maintain consistent recommendations
- **GitHub Webhooks** — auto-triggered on PR `opened`, `synchronize`, `reopened`; responds in < 1 s, runs review as a background task
- **Inline review comments** posted via GitHub REST API with severity badges (🔴 HIGH / 🟡 MEDIUM / 🔵 LOW) and CWE references
- Works with **SAP GitHub Enterprise** (`github.tools.sap`) out of the box; configurable for `github.com`

---

## Architecture

```
GitHub Webhook  POST /webhook
       │
       ▼
FastAPI (app/main.py)
  HMAC-SHA256 verify → filter action → BackgroundTask
       │
       ▼
Security Scanner (app/security/)          FAISS Store (app/feedback/)
  12 regex detectors on added lines  ←→  similarity search on past findings
       │                                        │
       └───────────────┬────────────────────────┘
                       ▼
              Format inline comments
                       │
                       ▼
         GitHub REST API  →  PR inline review
```

---

## Project Structure

```
AI-Powered Code Review Buddy/
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
├── app/
│   ├── config.py                  # Pydantic Settings (reads .env)
│   ├── main.py                    # FastAPI app + /health + /webhook
│   ├── github_client.py           # PyGithub wrapper (SAP Enterprise)
│   ├── security/
│   │   ├── patterns.py            # 12 Finding detectors + Finding dataclass
│   │   └── scanner.py             # scan_files() — parses diffs, runs detectors
│   ├── feedback/
│   │   └── store.py               # FeedbackStore (FAISS + HuggingFace embeddings)
│   ├── agent/
│   │   ├── tools.py               # LangChain @tool functions
│   │   └── review_agent.py        # build_review_agent() + SYSTEM_PROMPT
│   └── utils/
│       ├── diff_parser.py         # unified diff → {diff_position: line_number}
│       └── webhook.py             # HMAC-SHA256 signature verification
└── tests/
    ├── test_security_scanner.py   # 27 tests — all 12 patterns + edge cases
    ├── test_diff_parser.py        # 9 tests — position/line mapping
    ├── test_feedback_store.py     # 6 tests — cold start, add, save, reload
    └── test_webhook.py            # 13 tests — signature, filtering, formatting
```

---

## Quick Start

### 1. Install dependencies

```bash
pip3 install -r requirements.txt
```

> **First run:** `sentence-transformers/all-MiniLM-L6-v2` (~80 MB) is downloaded automatically when the server starts.

### 2. Configure

```bash
cp .env.example .env
```

Edit `.env`:

```ini
GITHUB_TOKEN=ghp_your_personal_access_token   # repo scope required
GITHUB_WEBHOOK_SECRET=<run: python3 -c "import secrets; print(secrets.token_hex(32))">
GITHUB_BASE_URL=https://github.tools.sap/api/v3   # or https://api.github.com
```

Anthropic credentials are auto-detected from `~/.claude/settings.json` when using the corporate proxy, or set:

```ini
ANTHROPIC_AUTH_TOKEN=your_oauth_token
ANTHROPIC_BASE_URL=http://localhost:6655/anthropic/
```

### 3. Run

```bash
uvicorn app.main:app --reload --port 8000
```

### 4. Expose for GitHub webhooks

```bash
ngrok http 8000
```

Configure the webhook in your GitHub repository:

- **URL:** `https://<id>.ngrok.io/webhook`
- **Content type:** `application/json`
- **Secret:** value of `GITHUB_WEBHOOK_SECRET` from `.env`
- **Events:** Pull requests only

### 5. Test

```bash
# Health check
curl http://localhost:8000/health

# Simulate a signed webhook
python3 - <<'EOF'
import hmac, hashlib, json, requests

SECRET = "your_webhook_secret_here"
PAYLOAD = json.dumps({
    "action": "opened",
    "pull_request": {"number": 1},
    "repository": {"full_name": "org/repo"}
})

sig = "sha256=" + hmac.new(SECRET.encode(), PAYLOAD.encode(), hashlib.sha256).hexdigest()
r = requests.post(
    "http://localhost:8000/webhook",
    data=PAYLOAD,
    headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": sig,
             "Content-Type": "application/json"}
)
print(r.status_code, r.json())
EOF
```

---

## Running Tests

```bash
python3 -m pytest tests/ -v
# 55 tests, all passing
```

---

## Security Patterns Detected

| # | Pattern | Severity | CWE | Example |
|---|---------|----------|-----|---------|
| 1 | SQL Injection | 🔴 HIGH | CWE-89 | `f"SELECT * FROM t WHERE id={uid}"` |
| 2 | Hardcoded Secret | 🔴 HIGH | CWE-798 | `api_key = "sk-abc123..."` |
| 3 | Path Traversal | 🟡 MEDIUM | CWE-22 | `open(request.args["file"])` |
| 4 | Command Injection | 🔴 HIGH | CWE-78 | `subprocess.run(cmd, shell=True)` |
| 5 | SSRF | 🟡 MEDIUM | CWE-918 | `requests.get(request.args["url"])` |
| 6 | Insecure Deserialization | 🔴 HIGH | CWE-502 | `pickle.loads(data)` |
| 7 | XSS | 🟡 MEDIUM | CWE-79 | `div.innerHTML = userInput` |
| 8 | Weak Crypto | 🔵 LOW | CWE-327 | `hashlib.md5(password)` |
| 9 | Insecure Randomness | 🔵 LOW | CWE-330 | `random.randint()` for tokens |
| 10 | Open Redirect | 🔵 LOW | CWE-601 | `redirect(request.args["next"])` |
| 11 | XXE Injection | 🟡 MEDIUM | CWE-611 | `ET.parse(user_file)` |
| 12 | LDAP Injection | 🟡 MEDIUM | CWE-90 | `"(&(cn=" + username + "))"` |

---

## Example Review Comment

```markdown
🔴 [HIGH] SQL_INJECTION (CWE-89)

User-controlled data appears to be interpolated directly into a SQL query,
enabling SQL injection attacks.

**Recommendation:** Use parameterized queries or prepared statements.
Never concatenate user input into SQL strings.

*Similar past finding (score: 0.94): Use parameterized queries consistently.*
```

---

## Feedback Learning Loop

After each review:
1. All findings are embedded using `sentence-transformers/all-MiniLM-L6-v2`
2. Embeddings are stored in a local FAISS index (`./faiss_index/`)
3. On subsequent reviews, the 3 most similar past findings are retrieved
4. If similarity ≥ 0.7, a "similar past finding" note is appended to the comment

This ensures recommendations stay consistent across reviews and teams.

---

## Configuration Reference

| Variable | Default | Description |
|----------|---------|-------------|
| `GITHUB_TOKEN` | — | PAT with `repo` scope |
| `GITHUB_WEBHOOK_SECRET` | — | HMAC secret (32+ random hex chars) |
| `GITHUB_BASE_URL` | `https://github.tools.sap/api/v3` | GitHub API base URL |
| `REVIEW_MODEL` | `claude-sonnet-5` | Claude model ID |
| `FAISS_INDEX_PATH` | `./faiss_index` | Path to persist FAISS index |
| `ANTHROPIC_AUTH_TOKEN` | (from `~/.claude/settings.json`) | Anthropic OAuth token |
| `ANTHROPIC_BASE_URL` | (from `~/.claude/settings.json`) | Anthropic proxy URL |
