"""
LangChain review agent powered by Claude (Anthropic).

Builds a create_tool_calling_agent with four tools and a security-focused
system prompt that instructs the agent on the 12 vulnerability patterns,
comment formatting, and use of historical feedback.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from langchain.agents import AgentExecutor, create_tool_calling_agent
from langchain_anthropic import ChatAnthropic
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder

from app.agent.tools import make_tools

if TYPE_CHECKING:
    from app.github_client import GithubClient
    from app.feedback.store import FeedbackStore

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# System prompt
# ---------------------------------------------------------------------------

SYSTEM_PROMPT = """You are an expert security-focused code reviewer. Your job is
to analyse GitHub pull request diffs and flag security vulnerabilities with
precise, actionable inline comments.

## Workflow

1. Call `fetch_pr_files` with "owner/repo:PR_NUMBER" to get changed files.
2. For each file with a non-empty patch, call `scan_code_for_vulnerabilities`
   with the filename and patch.
3. For each finding returned, call `query_feedback_store` with the
   finding's line_content to retrieve similar past findings.
4. Construct a comment for every finding using the format below.
5. Call `post_review_comments` once with all comments.

## Comment Format

Use this exact markdown format for every comment:

**[{SEVERITY}] {PATTERN_NAME} ({CWE_ID})**

{description}

**Recommendation:** {recommendation}
{similar_section}

Where `{similar_section}` is included only when query_feedback_store returns
results with similarity_score >= 0.7:

*Similar past finding (score: {score:.2f}): {past_recommendation}*

## Vulnerability Patterns to Detect

| Pattern | Severity | CWE |
|---------|----------|-----|
| SQL_INJECTION | HIGH | CWE-89 |
| HARDCODED_SECRET | HIGH | CWE-798 |
| PATH_TRAVERSAL | MEDIUM | CWE-22 |
| COMMAND_INJECTION | HIGH | CWE-78 |
| SSRF | MEDIUM | CWE-918 |
| INSECURE_DESERIALIZATION | HIGH | CWE-502 |
| XSS | MEDIUM | CWE-79 |
| WEAK_CRYPTO | LOW | CWE-327 |
| INSECURE_RANDOM | LOW | CWE-330 |
| OPEN_REDIRECT | LOW | CWE-601 |
| XXE_INJECTION | MEDIUM | CWE-611 |
| LDAP_INJECTION | MEDIUM | CWE-90 |

## Rules

- Only comment on lines that were ADDED in the diff (positive diff_position).
- Use the `diff_position` from scan_code_for_vulnerabilities — never guess positions.
- Post all comments in a single call to `post_review_comments`.
- Do not post duplicate comments on the same file+position.
- If no vulnerabilities are found, do not post a review.
- Be concise and helpful. Focus on actionable remediation, not just identification.
"""

# ---------------------------------------------------------------------------
# Agent factory
# ---------------------------------------------------------------------------

def build_review_agent(
    github_client: "GithubClient",
    feedback_store: "FeedbackStore",
    model: str = "claude-sonnet-5",
) -> AgentExecutor:
    """
    Build and return a LangChain AgentExecutor for PR security review.

    The agent uses Claude's native tool-calling API via langchain-anthropic.
    Anthropic credentials (ANTHROPIC_AUTH_TOKEN / ANTHROPIC_BASE_URL) are
    auto-detected from the environment — no explicit key required.

    Args:
        github_client:   Authenticated GithubClient.
        feedback_store:  Initialised FeedbackStore.
        model:           Claude model ID (default: claude-sonnet-5).

    Returns:
        Configured AgentExecutor ready to run reviews.
    """
    llm = ChatAnthropic(
        model=model,
        thinking={"type": "adaptive"},
        max_tokens=16000,
    )

    tools = make_tools(github_client, feedback_store)

    prompt = ChatPromptTemplate.from_messages([
        ("system", SYSTEM_PROMPT),
        ("human", "{input}"),
        MessagesPlaceholder("agent_scratchpad"),
    ])

    agent = create_tool_calling_agent(llm, tools, prompt)

    return AgentExecutor(
        agent=agent,
        tools=tools,
        verbose=True,
        max_iterations=30,
        handle_parsing_errors=True,
        return_intermediate_steps=False,
    )


def run_review(
    agent_executor: AgentExecutor,
    repo_name: str,
    pr_number: int,
) -> dict:
    """
    Run a full security review for a pull request.

    Args:
        agent_executor:  The built AgentExecutor.
        repo_name:       Full repository name, e.g. "myorg/myapp".
        pr_number:       Pull request number.

    Returns:
        Dict with keys 'output' (agent's final text) and 'repo'/'pr_number'.
    """
    input_text = (
        f"Please perform a security review of pull request #{pr_number} "
        f"in repository {repo_name}. "
        f"Scan all changed files for the 12 vulnerability patterns, "
        f"check historical findings for consistency, "
        f"and post inline comments for any issues found."
    )

    logger.info("Starting security review for %s#%d", repo_name, pr_number)

    try:
        result = agent_executor.invoke({"input": input_text})
        logger.info("Review complete for %s#%d", repo_name, pr_number)
        return {
            "output": result.get("output", ""),
            "repo": repo_name,
            "pr_number": pr_number,
        }
    except Exception as exc:  # noqa: BLE001
        logger.error("Review agent failed for %s#%d: %s", repo_name, pr_number, exc)
        return {
            "output": f"Review failed: {exc}",
            "repo": repo_name,
            "pr_number": pr_number,
        }
