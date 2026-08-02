"""
Tests for the FAISS feedback store.

The embedding model (sentence-transformers) requires a ~80MB download on first
run. To keep tests fast and offline-safe, we mock the HuggingFaceEmbeddings
class with a deterministic lightweight embedder that is a proper
langchain_core.embeddings.Embeddings subclass.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from unittest.mock import patch

import numpy as np
import pytest

try:
    from langchain_core.embeddings import Embeddings as _BaseEmbeddings
except ImportError:
    _BaseEmbeddings = object  # type: ignore[assignment,misc]


# ---------------------------------------------------------------------------
# Minimal Finding stub (mirrors app.security.patterns.Finding)
# ---------------------------------------------------------------------------

@dataclass
class _Finding:
    pattern_name: str
    severity: str
    file_path: str
    line_number: int
    diff_position: int
    line_content: str
    description: str
    recommendation: str
    cwe_id: str


def _make_finding(
    pattern="SQL_INJECTION",
    severity="HIGH",
    line="cursor.execute(f'SELECT {uid}')",
):
    return _Finding(
        pattern_name=pattern,
        severity=severity,
        file_path="db.py",
        line_number=1,
        diff_position=1,
        line_content=line,
        description="SQL injection risk.",
        recommendation="Use parameterised queries.",
        cwe_id="CWE-89",
    )


# ---------------------------------------------------------------------------
# Fake embeddings — no model download, proper Embeddings ABC
# ---------------------------------------------------------------------------

class _FakeEmbeddings(_BaseEmbeddings):
    """Returns deterministic 32-dim normalised float vectors."""

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._hash_embed(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._hash_embed(text)

    @staticmethod
    def _hash_embed(text: str) -> list[float]:
        seed = abs(hash(text)) % (2**31)
        rng = np.random.default_rng(seed)
        vec = rng.standard_normal(32).astype(np.float32)
        norm = np.linalg.norm(vec)
        return (vec / norm if norm > 0 else vec).tolist()


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture()
def tmp_index(tmp_path):
    idx = str(tmp_path / "faiss_index")
    yield idx
    if os.path.exists(idx):
        shutil.rmtree(idx)


def _make_store(index_path: str):
    """Create a FeedbackStore with mocked HuggingFaceEmbeddings."""
    try:
        from langchain_community.vectorstores import FAISS
    except ImportError:
        pytest.skip("langchain-community not installed")

    import app.feedback.store as store_mod

    fake = _FakeEmbeddings()

    # Patch _load_deps so __init__ doesn't try to download the real model,
    # then set the module-level globals directly before instantiation.
    def _fake_load_deps():
        store_mod._FAISS = FAISS
        store_mod._HuggingFaceEmbeddings = lambda **_kw: fake

    with patch("app.feedback.store._load_deps", side_effect=_fake_load_deps):
        from app.feedback.store import FeedbackStore
        store = FeedbackStore(index_path)

    # Replace the embeddings object with our fake after init
    store._embeddings = fake
    return store


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_cold_start_returns_empty(tmp_index):
    """Before any findings are stored, similarity search returns []."""
    store = _make_store(tmp_index)
    result = store.get_similar_findings("SELECT * FROM users")
    assert result == []


def test_add_then_search(tmp_index):
    """After adding a finding, similar snippets are returned."""
    store = _make_store(tmp_index)
    store.add_findings(
        [_make_finding()],
        pr_url="https://github.tools.sap/org/repo/pull/1",
    )

    results = store.get_similar_findings("cursor.execute(f'SELECT {uid}')")
    assert len(results) >= 1
    first = results[0]
    assert first["pattern_name"] == "SQL_INJECTION"
    assert first["recommendation"] == "Use parameterised queries."
    assert 0.0 <= first["similarity_score"] <= 1.0


def test_save_and_reload(tmp_index):
    """Saved index loads correctly and is searchable after reload."""
    store = _make_store(tmp_index)
    store.add_findings(
        [_make_finding()],
        pr_url="https://github.tools.sap/org/repo/pull/2",
    )
    store.save()

    assert os.path.exists(os.path.join(tmp_index, "index.faiss"))
    assert os.path.exists(os.path.join(tmp_index, "index.pkl"))

    store2 = _make_store(tmp_index)
    results = store2.get_similar_findings("SELECT * FROM users WHERE id=")
    assert len(results) >= 1


def test_add_multiple_findings(tmp_index):
    """Multiple findings of different types are all stored."""
    store = _make_store(tmp_index)
    store.add_findings(
        [
            _make_finding("SQL_INJECTION", "HIGH"),
            _make_finding("COMMAND_INJECTION", "HIGH", "os.system(user_cmd)"),
            _make_finding("WEAK_CRYPTO", "LOW", "hashlib.md5(data)"),
        ],
        pr_url="https://github.tools.sap/org/repo/pull/3",
    )

    results = store.get_similar_findings("hashlib.md5(password)", k=5)
    assert len(results) >= 1


def test_save_empty_store_is_noop(tmp_index):
    """Saving an empty store should not create files or raise."""
    store = _make_store(tmp_index)
    store.save()
    assert not os.path.exists(os.path.join(tmp_index, "index.faiss"))


def test_metadata_fields_present(tmp_index):
    """Returned results include all expected metadata fields."""
    store = _make_store(tmp_index)
    store.add_findings(
        [_make_finding()],
        pr_url="https://github.tools.sap/org/repo/pull/4",
    )

    results = store.get_similar_findings("sql inject")
    assert results
    keys = set(results[0].keys())
    expected = {"pattern_name", "severity", "recommendation", "cwe_id", "similarity_score", "pr_url"}
    assert expected <= keys
