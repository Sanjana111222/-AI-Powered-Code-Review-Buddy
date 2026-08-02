"""
FastAPI application — GitHub webhook receiver for automated PR security review.

Endpoints:
  GET  /health   — liveness check
  POST /webhook  — receives GitHub pull_request webhook events

Webhook flow:
  1. Verify HMAC-SHA256 signature (X-Hub-Signature-256)
  2. Accept only pull_request events with action opened/synchronize/reopened
  3. Respond immediately with 202 Accepted
  4. Run the full agent review as a background task
  5. Post inline comments back to GitHub via REST API
  6. Persist findings to the FAISS feedback store
"""

from __future__ import annotations

import json
import logging
import os
from contextlib import asynccontextmanager
from typing import Any

from dotenv import load_dotenv
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request, Response

load_dotenv()

from app.config import settings  # noqa: E402 — load_dotenv must run first
from app.feedback.store import FeedbackStore
from app.github_client import GithubClient
from app.utils.webhook import verify_signature

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Application state (initialised in lifespan)
# ---------------------------------------------------------------------------

_github_client: GithubClient | None = None
_feedback_store: FeedbackStore | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialise shared resources on startup; clean up on shutdown."""
    global _github_client, _feedback_store

    logger.info("Initialising GitHub client (base_url=%s)", settings.github_base_url)
    _github_client = GithubClient(
        token=settings.github_token,
        base_url=settings.github_base_url,
    )

    logger.info("Loading feedback store from %s", settings.faiss_index_path)
    _feedback_store = FeedbackStore(settings.faiss_index_path)

    yield

    logger.info("Saving feedback store on shutdown…")
    if _feedback_store is not None:
        _feedback_store.save()


app = FastAPI(
    title="AI-Powered Code Review Buddy",
    description="Automated security PR review using LangChain agents and Claude.",
    version="1.0.0",
    lifespan=lifespan,
)


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.get("/health")
async def health() -> dict:
    """Liveness check."""
    return {"status": "ok", "model": settings.review_model}


@app.post("/webhook", status_code=202)
async def webhook(
    request: Request,
    background_tasks: BackgroundTasks,
) -> dict:
    """
    GitHub webhook receiver.

    Verifies the HMAC-SHA256 signature, filters for pull_request events with
    an actionable action, and schedules the review as a background task so
    GitHub's 10-second timeout is never hit.
    """
    # 1. Read raw bytes BEFORE any JSON parsing (stream is consumed once)
    body = await request.body()

    # 2. Verify HMAC-SHA256 signature
    signature_header = request.headers.get("X-Hub-Signature-256")
    if not verify_signature(body, signature_header, settings.github_webhook_secret):
        logger.warning("Webhook signature verification failed.")
        raise HTTPException(status_code=401, detail="Invalid signature.")

    # 3. Parse JSON payload
    try:
        payload: dict[str, Any] = json.loads(body)
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="Invalid JSON payload.")

    # 4. Filter by event type
    event_type = request.headers.get("X-GitHub-Event", "")
    if event_type != "pull_request":
        logger.debug("Ignoring non-pull_request event: %s", event_type)
        return {"status": "ignored", "reason": f"event type '{event_type}' not handled"}

    action = payload.get("action", "")
    if action not in {"opened", "synchronize", "reopened"}:
        logger.debug("Ignoring pull_request action: %s", action)
        return {"status": "ignored", "reason": f"action '{action}' not handled"}

    # 5. Extract repo and PR number
    repo_name: str = payload.get("repository", {}).get("full_name", "")
    pr_number: int = payload.get("pull_request", {}).get("number", 0)

    if not repo_name or not pr_number:
        raise HTTPException(status_code=400, detail="Missing repository or pull_request in payload.")

    logger.info("Scheduling review for %s#%d (action=%s)", repo_name, pr_number, action)

    # 6. Schedule background review (respond immediately to GitHub)
    background_tasks.add_task(
        _run_review_background,
        repo_name=repo_name,
        pr_number=pr_number,
    )

    return {"status": "accepted", "repo": repo_name, "pr_number": pr_number}


# ---------------------------------------------------------------------------
# Background task
# ---------------------------------------------------------------------------

def _run_review_background(repo_name: str, pr_number: int) -> None:
    """
    Full agent review pipeline — runs in a background thread.

    Steps:
      1. Fetch PR files via GitHub API
      2. Run static security scan (12 patterns)
      3. Enrich findings with FAISS similarity context
      4. Build inline review comments with formatted markdown
      5. Post review to GitHub
      6. Persist new findings to feedback store
    """
    from app.security.scanner import scan_files
    from app.utils.diff_parser import line_number_to_diff_position

    logger.info("Background review starting for %s#%d", repo_name, pr_number)

    if _github_client is None or _feedback_store is None:
        logger.error("Clients not initialised — cannot run review.")
        return

    try:
        # ── 1. Fetch PR files ──────────────────────────────────────────────
        files = _github_client.get_pr_files(repo_name, pr_number)
        pr_info = _github_client.get_pr_info(repo_name, pr_number)
        pr_url = pr_info["url"]

        if not files:
            logger.info("No files in PR %s#%d; skipping review.", repo_name, pr_number)
            return

        # ── 2. Static security scan ───────────────────────────────────────
        findings = scan_files(files)

        if not findings:
            logger.info("No security findings in %s#%d.", repo_name, pr_number)
            return

        logger.info("Found %d issue(s) in %s#%d.", len(findings), repo_name, pr_number)

        # ── 3. Enrich with FAISS similarity context ───────────────────────
        comments = []
        for finding in findings:
            similar = _feedback_store.get_similar_findings(
                finding.line_content.strip(), k=3
            )

            # Build comment body
            body = _format_comment(finding, similar)

            comments.append({
                "path": finding.file_path,
                "position": finding.diff_position,
                "body": body,
            })

        # ── 4. Post review to GitHub ──────────────────────────────────────
        if comments:
            summary = (
                f"**AI Security Review** — found {len(comments)} issue(s) "
                f"across {len(set(c['path'] for c in comments))} file(s).\n\n"
                f"Powered by [AI Code Review Buddy](https://github.tools.sap) "
                f"using Claude + LangChain + FAISS feedback loop."
            )
            _github_client.create_review_with_comments(
                repo_name=repo_name,
                pr_number=pr_number,
                comments=comments,
                body=summary,
            )

        # ── 5. Persist findings ───────────────────────────────────────────
        _feedback_store.add_findings(findings, pr_url=pr_url)
        _feedback_store.save()

        logger.info("Review complete for %s#%d. Posted %d comment(s).", repo_name, pr_number, len(comments))

    except Exception as exc:  # noqa: BLE001
        logger.error("Review failed for %s#%d: %s", repo_name, pr_number, exc, exc_info=True)


def _format_comment(finding: Any, similar: list[dict]) -> str:
    """
    Build a markdown-formatted inline review comment.

    Includes severity badge, CWE ID, description, recommendation,
    and optionally a similar-past-finding note from the feedback store.
    """
    severity_emoji = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🔵"}.get(finding.severity, "⚪")

    lines = [
        f"**{severity_emoji} [{finding.severity}] {finding.pattern_name} ({finding.cwe_id})**",
        "",
        finding.description,
        "",
        f"**Recommendation:** {finding.recommendation}",
    ]

    # Inject similar-past-finding note when similarity is high enough
    relevant_similar = [s for s in similar if s.get("similarity_score", 0) >= 0.7]
    if relevant_similar:
        top = relevant_similar[0]
        score = top["similarity_score"]
        rec = top["recommendation"]
        lines.append("")
        lines.append(f"*Similar past finding (score: {score:.2f}): {rec}*")

    return "\n".join(lines)
