"""
Unified diff position parser.

GitHub's pull request review comment API requires a `position` value that
counts every line in a diff hunk (context, added, and removed) from 1.
This is NOT the same as the actual file line number.

Reference: https://docs.github.com/en/rest/pulls/comments#create-a-review-comment-for-a-pull-request
"""

from __future__ import annotations

import re

_HUNK_HEADER_RE = re.compile(r'^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@')


def parse_diff_positions(patch: str) -> dict[int, int]:
    """
    Parse a unified diff patch string and return a mapping of
    ``{diff_position: actual_line_number}`` for every *added* line.

    ``diff_position`` starts at 1 for the first line of each hunk and
    increments for every line (context, added, or removed).  Only added
    lines (starting with '+', excluding the '+++' header) are included
    in the returned dict because those are the lines we can comment on.

    Args:
        patch: The unified diff string for a single file (as returned by
               the GitHub API ``files[].patch`` field).

    Returns:
        A dict mapping diff_position → file line number for added lines.
        Returns an empty dict for empty or None patches.

    Example:
        Given the patch::

            @@ -10,3 +15,4 @@
             context line     ← pos 1, line 15 (context, not in result)
            -deleted line     ← pos 2 (no new line number)
            +added line A     ← pos 3, line 15 → included
            +added line B     ← pos 4, line 16 → included
             context line     ← pos 5, line 17 (context, not in result)

        Returns: ``{3: 15, 4: 16}``
    """
    if not patch:
        return {}

    result: dict[int, int] = {}
    current_line = 0
    diff_pos = 0

    for raw_line in patch.splitlines():
        hunk_match = _HUNK_HEADER_RE.match(raw_line)
        if hunk_match:
            # New hunk: reset counters; the new-file section starts here
            current_line = int(hunk_match.group(1)) - 1
            diff_pos = 0
            continue

        if raw_line.startswith('+++'):
            continue

        diff_pos += 1

        if raw_line.startswith('+'):
            current_line += 1
            result[diff_pos] = current_line
        elif raw_line.startswith('-'):
            pass  # removed lines don't advance the new-file pointer
        else:
            current_line += 1  # context line advances both counters

    return result


def line_number_to_diff_position(patch: str, target_line: int) -> int | None:
    """
    Given an actual file line number, return its diff position within the
    patch, or None if the line is not present as an added line in the diff.

    Useful when a scanner produces findings keyed by line number and we
    need to translate back to diff position for the GitHub API.
    """
    pos_map = parse_diff_positions(patch)
    # Invert the mapping for the lookup
    line_to_pos = {v: k for k, v in pos_map.items()}
    return line_to_pos.get(target_line)
