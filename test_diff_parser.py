"""
Tests for the unified diff position parser.
"""

import pytest
from app.utils.diff_parser import parse_diff_positions, line_number_to_diff_position


# ─── parse_diff_positions ─────────────────────────────────────────────────

def test_empty_patch_returns_empty():
    assert parse_diff_positions("") == {}
    assert parse_diff_positions(None) == {}  # type: ignore[arg-type]


def test_single_added_line():
    patch = "@@ -1,0 +1,1 @@\n+new line here"
    result = parse_diff_positions(patch)
    assert result == {1: 1}


def test_context_and_added_lines():
    """Context lines should not appear in result; their line numbers still advance."""
    patch = (
        "@@ -10,3 +15,4 @@\n"
        " context line\n"    # pos 1, new line 15 — context, skip
        "-deleted line\n"    # pos 2, no new line number (- lines don't advance new pointer)
        "+added line A\n"    # pos 3, new line 16 (context advanced to 15, delete didn't advance, add → 16)
        "+added line B\n"    # pos 4, new line 17
        " context line\n"    # pos 5, new line 18 — context, skip
    )
    result = parse_diff_positions(patch)
    assert result == {3: 16, 4: 17}


def test_multiple_hunks():
    """Each hunk resets diff_pos and current_line independently."""
    patch = (
        "@@ -1,2 +1,2 @@\n"
        " context\n"          # pos 1
        "+first add\n"        # pos 2, line 2
        "@@ -10,2 +10,3 @@\n"
        "+second add\n"       # pos 1 (reset), line 10
        " context\n"          # pos 2
        "+third add\n"        # pos 3, line 12
    )
    result = parse_diff_positions(patch)
    assert result == {2: 2, 1: 10, 3: 12}


def test_only_deleted_lines():
    """A patch with only deletions should return an empty dict."""
    patch = "@@ -5,3 +5,0 @@\n-line one\n-line two\n-line three\n"
    assert parse_diff_positions(patch) == {}


def test_file_header_lines_ignored():
    """'+++' header lines must not be counted."""
    patch = (
        "--- a/file.py\n"
        "+++ b/file.py\n"
        "@@ -1,1 +1,2 @@\n"
        " context\n"
        "+added\n"
    )
    result = parse_diff_positions(patch)
    # context is line 1, added is line 2
    assert result == {2: 2}


# ─── line_number_to_diff_position ─────────────────────────────────────────

def test_line_number_to_diff_position_found():
    patch = (
        "@@ -10,3 +15,4 @@\n"
        " context line\n"
        "-deleted line\n"
        "+added line A\n"    # pos 3, line 16 (context advanced to 15, delete skips, add → 16)
        "+added line B\n"    # pos 4, line 17
    )
    assert line_number_to_diff_position(patch, 16) == 3
    assert line_number_to_diff_position(patch, 17) == 4


def test_line_number_to_diff_position_not_found():
    patch = "@@ -1,1 +1,1 @@\n context\n"
    assert line_number_to_diff_position(patch, 99) is None


def test_line_number_to_diff_position_context_line_not_found():
    """Context lines should not be returned (they cannot be commented on)."""
    patch = "@@ -1,2 +1,2 @@\n context\n+added\n"
    # Line 1 is context, not added — should not be in result
    assert line_number_to_diff_position(patch, 1) is None
    # Line 2 is added
    assert line_number_to_diff_position(patch, 2) == 2
