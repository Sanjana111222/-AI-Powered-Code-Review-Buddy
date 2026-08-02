"""
GitHub API client wrapper using PyGithub.

Provides PR file fetching and inline review comment posting against
SAP GitHub Enterprise (or any GitHub instance configured via GITHUB_BASE_URL).
"""

from __future__ import annotations

import logging
from typing import Optional

from github import Github, GithubException
from github.PullRequest import PullRequest
from github.Repository import Repository

logger = logging.getLogger(__name__)


class GithubClient:
    """Thin wrapper around PyGithub for PR review operations."""

    def __init__(self, token: str, base_url: str = "https://github.tools.sap/api/v3"):
        self._gh = Github(base_url=base_url, login_or_token=token)
        self._base_url = base_url

    # ------------------------------------------------------------------
    # PR file access
    # ------------------------------------------------------------------

    def get_pr_files(self, repo_name: str, pr_number: int) -> list[dict]:
        """
        Fetch the list of changed files for a pull request.

        Args:
            repo_name:  Full repository name, e.g. ``"org/repo"``.
            pr_number:  Pull request number.

        Returns:
            List of dicts with keys:
              - ``filename``   – file path relative to repo root
              - ``patch``      – unified diff string (may be absent for binary files)
              - ``status``     – "added" | "modified" | "removed" | "renamed"
              - ``additions``  – number of added lines
              - ``deletions``  – number of deleted lines
        """
        repo = self._get_repo(repo_name)
        pr = repo.get_pull(pr_number)

        files = []
        for f in pr.get_files():
            files.append({
                "filename": f.filename,
                "patch": getattr(f, "patch", "") or "",
                "status": f.status,
                "additions": f.additions,
                "deletions": f.deletions,
            })

        logger.info(
            "Fetched %d files for %s#%d", len(files), repo_name, pr_number
        )
        return files

    def get_pr_info(self, repo_name: str, pr_number: int) -> dict:
        """Return basic metadata about a PR (title, body, author, base/head)."""
        repo = self._get_repo(repo_name)
        pr = repo.get_pull(pr_number)
        return {
            "title": pr.title,
            "body": pr.body or "",
            "author": pr.user.login,
            "base_branch": pr.base.ref,
            "head_branch": pr.head.ref,
            "head_sha": pr.head.sha,
            "url": pr.html_url,
        }

    # ------------------------------------------------------------------
    # Review comment posting
    # ------------------------------------------------------------------

    def create_review_with_comments(
        self,
        repo_name: str,
        pr_number: int,
        comments: list[dict],
        body: str = "Automated security review by AI Code Review Buddy.",
    ) -> Optional[str]:
        """
        Post an inline code review with comments on specific diff positions.

        Args:
            repo_name:  Full repository name.
            pr_number:  Pull request number.
            comments:   List of dicts, each with:
                          - ``path``      – file path
                          - ``position``  – diff position (from diff_parser)
                          - ``body``      – markdown comment text
            body:       Overall review summary text.

        Returns:
            The HTML URL of the created review, or None on failure.
        """
        if not comments:
            logger.info("No comments to post for %s#%d", repo_name, pr_number)
            return None

        repo = self._get_repo(repo_name)
        pr = repo.get_pull(pr_number)

        # Build the PyGithub comment structure
        gh_comments = [
            {
                "path": c["path"],
                "position": c["position"],
                "body": c["body"],
            }
            for c in comments
            if c.get("position") is not None
        ]

        if not gh_comments:
            logger.warning(
                "All comments for %s#%d had no valid diff position; skipping review.",
                repo_name, pr_number,
            )
            return None

        try:
            review = pr.create_review(
                body=body,
                event="COMMENT",  # COMMENT = leave comments without approve/reject
                comments=gh_comments,
            )
            logger.info(
                "Posted review with %d comment(s) on %s#%d: %s",
                len(gh_comments), repo_name, pr_number, review.html_url,
            )
            return review.html_url
        except GithubException as exc:
            logger.error(
                "Failed to post review on %s#%d: %s", repo_name, pr_number, exc
            )
            return None

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _get_repo(self, repo_name: str) -> Repository:
        try:
            return self._gh.get_repo(repo_name)
        except GithubException as exc:
            raise ValueError(f"Repository '{repo_name}' not found: {exc}") from exc
