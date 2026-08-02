"""
LangChain tool definitions for the code review agent.

Each tool is a closure over injected GithubClient and FeedbackStore instances,
wrapped with @tool so LangChain can bind them to the Claude function-calling API.
"""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING

from langchain_core.tools import tool

if TYPE_CHECKING:
    from app.github_client import GithubClient
    from app.feedback.store import FeedbackStore

logger = logging.getLogger(__name__)


def make_tools(github_client: "GithubClient", feedback_store: "FeedbackStore") -> list:
    """
    Return a list of LangChain tools wired to the provided clients.

    Args:
        github_client:   Authenticated GithubClient instance.
        feedback_store:  Initialised FeedbackStore for similarity lookups.
    """

    @tool
    def fetch_pr_files(repo_and_pr: str) -> str:
        """
        Fetch the list of files changed in a GitHub pull request.

        Input format: "owner/repo:PR_NUMBER"  e.g. "myorg/myapp:42"

        Returns a JSON array of objects with keys: filename, patch, status,
        additions, deletions. Each 'patch' field contains the unified diff
        for that file — use it to identify which lines were added.
        """
        try:
            repo_name, pr_str = repo_and_pr.split(":")
            pr_number = int(pr_str.strip())
        except (ValueError, AttributeError):
            return json.dumps({"error": f"Invalid input '{repo_and_pr}'. Expected 'owner/repo:PR_NUMBER'."})

        try:
            files = github_client.get_pr_files(repo_name.strip(), pr_number)
            return json.dumps(files)
        except Exception as exc:  # noqa: BLE001
            logger.error("fetch_pr_files failed: %s", exc)
            return json.dumps({"error": str(exc)})

    @tool
    def scan_code_for_vulnerabilities(input_json: str) -> str:
        """
        Scan a single file's unified diff patch for security vulnerabilities.

        Input: JSON object with keys:
          - "filename": path of the file being reviewed
          - "patch": unified diff string (the 'patch' field from fetch_pr_files)

        Returns a JSON array of findings. Each finding has: pattern_name,
        severity (HIGH/MEDIUM/LOW), line_number, diff_position, line_content,
        description, recommendation, cwe_id.

        Only lines that were ADDED in the diff (starting with '+') are scanned.
        """
        from app.security.scanner import scan_files

        try:
            data = json.loads(input_json)
        except json.JSONDecodeError as exc:
            return json.dumps({"error": f"Invalid JSON: {exc}"})

        filename = data.get("filename", "")
        patch = data.get("patch", "")

        if not patch:
            return json.dumps([])

        findings = scan_files([{"filename": filename, "patch": patch}])
        return json.dumps([
            {
                "pattern_name": f.pattern_name,
                "severity": f.severity,
                "file_path": f.file_path,
                "line_number": f.line_number,
                "diff_position": f.diff_position,
                "line_content": f.line_content,
                "description": f.description,
                "recommendation": f.recommendation,
                "cwe_id": f.cwe_id,
            }
            for f in findings
        ])

    @tool
    def query_feedback_store(code_snippet: str) -> str:
        """
        Retrieve similar past security findings from historical PR reviews.

        Input: A line of code or short description to match against past findings.

        Returns a JSON array of up to 3 similar past findings with keys:
        pattern_name, severity, recommendation, cwe_id, similarity_score, pr_url.

        Returns an empty array on cold start (no history yet). Use the results
        to ensure consistent severity ratings and recommendations across reviews.
        """
        try:
            similar = feedback_store.get_similar_findings(code_snippet, k=3)
            return json.dumps(similar)
        except Exception as exc:  # noqa: BLE001
            logger.warning("query_feedback_store failed: %s", exc)
            return json.dumps([])

    @tool
    def post_review_comments(input_json: str) -> str:
        """
        Post inline review comments on a GitHub pull request.

        Input: JSON object with keys:
          - "repo":       full repository name, e.g. "myorg/myapp"
          - "pr_number":  integer pull request number
          - "comments":   array of comment objects, each with:
              - "path":     file path
              - "position": diff position (from the finding's diff_position field)
              - "body":     markdown-formatted comment text

        Returns the URL of the created review, or an error message.

        IMPORTANT: Only post comments at diff positions that exist in the patch
        (use the diff_position values from scan_code_for_vulnerabilities).
        Format each comment body with severity badge, CWE ID, description,
        and recommendation. Keep comments actionable and concise.
        """
        try:
            data = json.loads(input_json)
        except json.JSONDecodeError as exc:
            return json.dumps({"error": f"Invalid JSON: {exc}"})

        repo = data.get("repo", "")
        pr_number = data.get("pr_number")
        comments = data.get("comments", [])

        if not repo or pr_number is None:
            return json.dumps({"error": "Missing required fields: 'repo' and 'pr_number'."})

        try:
            review_url = github_client.create_review_with_comments(
                repo_name=repo,
                pr_number=int(pr_number),
                comments=comments,
            )
            return json.dumps({"status": "posted", "review_url": review_url})
        except Exception as exc:  # noqa: BLE001
            logger.error("post_review_comments failed: %s", exc)
            return json.dumps({"error": str(exc)})

    return [fetch_pr_files, scan_code_for_vulnerabilities, query_feedback_store, post_review_comments]
