"""
Tests for the FastAPI webhook endpoint.

Uses FastAPI's TestClient and mocks the background review task so tests
don't require GitHub credentials or an Anthropic API key.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient


# ---------------------------------------------------------------------------
# Test fixtures and helpers
# ---------------------------------------------------------------------------

TEST_SECRET = "test_webhook_secret_32_chars_long"
TEST_TOKEN = "ghp_test_token"


def _sign(payload: bytes, secret: str = TEST_SECRET) -> str:
    """Compute X-Hub-Signature-256 for a raw payload."""
    digest = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _make_pr_payload(action: str = "opened", pr_number: int = 42) -> dict:
    return {
        "action": action,
        "pull_request": {"number": pr_number, "title": "Test PR"},
        "repository": {"full_name": "testorg/testrepo"},
    }


def _headers(payload: bytes, event: str = "pull_request") -> dict:
    return {
        "X-GitHub-Event": event,
        "X-Hub-Signature-256": _sign(payload),
        "Content-Type": "application/json",
    }


@pytest.fixture()
def client():
    """Create a TestClient with mocked settings and stubbed clients."""
    env_patch = {
        "GITHUB_TOKEN": TEST_TOKEN,
        "GITHUB_WEBHOOK_SECRET": TEST_SECRET,
        "GITHUB_BASE_URL": "https://github.tools.sap/api/v3",
        "REVIEW_MODEL": "claude-sonnet-5",
        "FAISS_INDEX_PATH": "/tmp/test_faiss_index",
    }

    mock_github = MagicMock()
    mock_store = MagicMock()
    mock_store.get_similar_findings.return_value = []

    with (
        patch.dict(os.environ, env_patch),
        # Patch the constructors so the lifespan doesn't hit real services
        patch("app.main.GithubClient", return_value=mock_github),
        patch("app.main.FeedbackStore", return_value=mock_store),
        patch("app.main._run_review_background"),
    ):
        from app.main import app
        with TestClient(app, raise_server_exceptions=True) as c:
            yield c


# ---------------------------------------------------------------------------
# Health endpoint
# ---------------------------------------------------------------------------

def test_health(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


# ---------------------------------------------------------------------------
# Signature verification
# ---------------------------------------------------------------------------

def test_invalid_signature_returns_401(client):
    payload = json.dumps(_make_pr_payload()).encode()
    resp = client.post(
        "/webhook",
        content=payload,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": "sha256=deadbeef",
            "Content-Type": "application/json",
        },
    )
    assert resp.status_code == 401


def test_missing_signature_returns_401(client):
    payload = json.dumps(_make_pr_payload()).encode()
    resp = client.post(
        "/webhook",
        content=payload,
        headers={"X-GitHub-Event": "pull_request", "Content-Type": "application/json"},
    )
    assert resp.status_code == 401


def test_valid_signature_accepted(client):
    payload = json.dumps(_make_pr_payload()).encode()
    resp = client.post("/webhook", content=payload, headers=_headers(payload))
    assert resp.status_code == 202


# ---------------------------------------------------------------------------
# Event filtering
# ---------------------------------------------------------------------------

def test_non_pr_event_is_ignored(client):
    payload = json.dumps({"ref": "refs/heads/main"}).encode()
    resp = client.post(
        "/webhook",
        content=payload,
        headers=_headers(payload, event="push"),
    )
    assert resp.status_code == 202
    assert resp.json()["status"] == "ignored"


def test_pr_action_closed_is_ignored(client):
    payload = json.dumps(_make_pr_payload(action="closed")).encode()
    resp = client.post("/webhook", content=payload, headers=_headers(payload))
    assert resp.status_code == 202
    assert resp.json()["status"] == "ignored"


def test_pr_action_labeled_is_ignored(client):
    payload = json.dumps(_make_pr_payload(action="labeled")).encode()
    resp = client.post("/webhook", content=payload, headers=_headers(payload))
    assert resp.status_code == 202
    assert resp.json()["status"] == "ignored"


# ---------------------------------------------------------------------------
# Accepted actions
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("action", ["opened", "synchronize", "reopened"])
def test_pr_opened_sync_reopened_accepted(client, action):
    payload = json.dumps(_make_pr_payload(action=action)).encode()
    resp = client.post("/webhook", content=payload, headers=_headers(payload))
    assert resp.status_code == 202
    body = resp.json()
    assert body["status"] == "accepted"
    assert body["repo"] == "testorg/testrepo"
    assert body["pr_number"] == 42


# ---------------------------------------------------------------------------
# Comment formatting
# ---------------------------------------------------------------------------

def test_format_comment_no_similar():
    from app.main import _format_comment
    from app.security.patterns import Finding

    finding = Finding(
        pattern_name="SQL_INJECTION",
        severity="HIGH",
        file_path="db.py",
        line_number=10,
        diff_position=3,
        line_content='    q = f"SELECT * FROM u WHERE id={uid}"',
        description="SQL injection risk.",
        recommendation="Use parameterised queries.",
        cwe_id="CWE-89",
    )
    comment = _format_comment(finding, [])
    assert "SQL_INJECTION" in comment
    assert "CWE-89" in comment
    assert "HIGH" in comment
    assert "Use parameterised queries." in comment
    assert "Similar past finding" not in comment


def test_format_comment_with_high_similarity():
    from app.main import _format_comment
    from app.security.patterns import Finding

    finding = Finding(
        pattern_name="SQL_INJECTION",
        severity="HIGH",
        file_path="db.py",
        line_number=10,
        diff_position=3,
        line_content='    q = f"SELECT * FROM u WHERE id={uid}"',
        description="SQL injection risk.",
        recommendation="Use parameterised queries.",
        cwe_id="CWE-89",
    )
    similar = [{
        "pattern_name": "SQL_INJECTION",
        "severity": "HIGH",
        "recommendation": "Always use parameterised queries.",
        "cwe_id": "CWE-89",
        "similarity_score": 0.92,
        "pr_url": "https://github.tools.sap/org/repo/pull/1",
    }]
    comment = _format_comment(finding, similar)
    assert "Similar past finding" in comment
    assert "0.92" in comment


def test_format_comment_low_similarity_excluded():
    from app.main import _format_comment
    from app.security.patterns import Finding

    finding = Finding(
        pattern_name="WEAK_CRYPTO",
        severity="LOW",
        file_path="crypto.py",
        line_number=5,
        diff_position=2,
        line_content="    hashlib.md5(data)",
        description="Weak hash.",
        recommendation="Use SHA-256.",
        cwe_id="CWE-327",
    )
    # Score below 0.7 threshold — should not appear in comment
    similar = [{"recommendation": "old rec", "similarity_score": 0.4, "pattern_name": "WEAK_CRYPTO", "severity": "LOW", "cwe_id": "CWE-327", "pr_url": ""}]
    comment = _format_comment(finding, similar)
    assert "Similar past finding" not in comment
