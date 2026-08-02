"""
GitHub webhook signature verification.

GitHub signs webhook payloads with HMAC-SHA256 using the webhook secret.
The signature is sent in the X-Hub-Signature-256 header as "sha256=<hex>".
"""

from __future__ import annotations

import hashlib
import hmac


def verify_signature(payload: bytes, signature_header: str | None, secret: str) -> bool:
    """
    Verify a GitHub webhook X-Hub-Signature-256 header.

    Args:
        payload:          Raw request body bytes (must be read before any JSON parsing).
        signature_header: Value of the X-Hub-Signature-256 header (e.g. "sha256=abc123").
        secret:           The webhook secret configured in GitHub.

    Returns:
        True if the signature is valid, False otherwise (including missing header).
    """
    if not signature_header:
        return False

    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"),
        payload,
        hashlib.sha256,
    ).hexdigest()

    # Use compare_digest to prevent timing attacks
    return hmac.compare_digest(expected, signature_header)
