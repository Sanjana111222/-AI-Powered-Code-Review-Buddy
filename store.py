"""
FAISS-backed feedback learning store.

Stores embeddings of past security findings so that future reviews can
retrieve similar past findings and maintain consistent recommendations.

Uses sentence-transformers/all-MiniLM-L6-v2 (local, ~80 MB, no API key).
Persists to disk as two files: index.faiss + index.pkl (via langchain-community).
"""

from __future__ import annotations

import json
import logging
import os
import pickle
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger(__name__)

# Lazy imports — heavy deps only loaded when FeedbackStore is instantiated
_FAISS = None
_HuggingFaceEmbeddings = None


def _load_deps():
    global _FAISS, _HuggingFaceEmbeddings
    if _FAISS is None:
        from langchain_community.vectorstores import FAISS
        _FAISS = FAISS
    if _HuggingFaceEmbeddings is None:
        try:
            from langchain_huggingface import HuggingFaceEmbeddings
        except ImportError:
            from langchain_community.embeddings import HuggingFaceEmbeddings
        _HuggingFaceEmbeddings = HuggingFaceEmbeddings


_EMBED_MODEL = "sentence-transformers/all-MiniLM-L6-v2"
_INDEX_FILE = "index.faiss"
_METADATA_FILE = "index.pkl"


class FeedbackStore:
    """
    Embedding-based store for historical PR review findings.

    Usage::

        store = FeedbackStore("./faiss_index")
        store.add_findings(findings, pr_url="https://github.../pulls/42")
        similar = store.get_similar_findings("cursor.execute(f'SELECT {uid}')", k=3)
        store.save()
    """

    def __init__(self, index_path: str):
        self._index_path = index_path
        _load_deps()
        self._embeddings = _HuggingFaceEmbeddings(
            model_name=_EMBED_MODEL,
            model_kwargs={"device": "cpu"},
            encode_kwargs={"normalize_embeddings": True},
        )
        self._store: Optional[object] = None  # FAISS instance or None on cold start
        self._load_or_create()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def add_findings(self, findings: list, pr_url: str) -> None:
        """
        Embed and store a list of Finding objects from a completed PR review.

        Args:
            findings: List of ``app.security.patterns.Finding`` instances.
            pr_url:   URL of the PR (stored as metadata for traceability).
        """
        if not findings:
            return

        texts = []
        metadatas = []
        for f in findings:
            text = f"{f.pattern_name}: {f.line_content.strip()} — {f.description}"
            texts.append(text)
            metadatas.append({
                "pattern_name": f.pattern_name,
                "severity": f.severity,
                "recommendation": f.recommendation,
                "cwe_id": f.cwe_id,
                "file_path": f.file_path,
                "pr_url": pr_url,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            })

        if self._store is None:
            self._store = _FAISS.from_texts(
                texts=texts,
                embedding=self._embeddings,
                metadatas=metadatas,
            )
        else:
            self._store.add_texts(texts=texts, metadatas=metadatas)

        logger.info("Added %d finding(s) from %s to feedback store.", len(findings), pr_url)

    def get_similar_findings(self, code_snippet: str, k: int = 3) -> list[dict]:
        """
        Retrieve past findings similar to the given code snippet.

        Returns an empty list on cold start (before any findings are stored).

        Args:
            code_snippet: The line of code or description to search against.
            k:            Maximum number of similar findings to return.

        Returns:
            List of dicts with keys: pattern_name, severity, recommendation,
            cwe_id, similarity_score, pr_url.
        """
        if self._store is None:
            return []

        try:
            docs_and_scores = self._store.similarity_search_with_score(
                code_snippet, k=k
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Similarity search failed: %s", exc)
            return []

        results = []
        for doc, score in docs_and_scores:
            meta = doc.metadata
            results.append({
                "pattern_name": meta.get("pattern_name", ""),
                "severity": meta.get("severity", ""),
                "recommendation": meta.get("recommendation", ""),
                "cwe_id": meta.get("cwe_id", ""),
                "pr_url": meta.get("pr_url", ""),
                # FAISS returns L2 distance; lower = more similar.
                # Convert to a 0–1 similarity score for display.
                "similarity_score": round(max(0.0, 1.0 - float(score)), 4),
            })

        return results

    def save(self) -> None:
        """Persist the FAISS index to disk."""
        if self._store is None:
            logger.debug("Nothing to save — store is empty.")
            return

        os.makedirs(self._index_path, exist_ok=True)
        self._store.save_local(self._index_path)
        logger.info("Feedback store saved to %s", self._index_path)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _load_or_create(self) -> None:
        """Load an existing index from disk, or start empty."""
        faiss_file = os.path.join(self._index_path, _INDEX_FILE)
        pkl_file = os.path.join(self._index_path, _METADATA_FILE)

        if os.path.exists(faiss_file) and os.path.exists(pkl_file):
            try:
                self._store = _FAISS.load_local(
                    self._index_path,
                    self._embeddings,
                    allow_dangerous_deserialization=True,
                )
                logger.info("Loaded existing feedback store from %s", self._index_path)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Could not load feedback store from %s (%s); starting fresh.",
                    self._index_path, exc,
                )
                self._store = None
        else:
            logger.info("No existing feedback store at %s; starting fresh.", self._index_path)
            self._store = None
