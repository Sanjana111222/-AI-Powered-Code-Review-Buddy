"""
Security scanner entry point.

Parses unified diffs, extracts added lines with their positions,
and runs all 12 vulnerability detectors on each line.
"""

from __future__ import annotations

import re
from typing import List

from app.security.patterns import ALL_DETECTORS, SEVERITY_ORDER, Finding


# Matches unified diff hunk headers: @@ -old_start,old_count +new_start,new_count @@
_HUNK_HEADER_RE = re.compile(r'^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@')


def _parse_added_lines(patch: str) -> list[tuple[int, int, str]]:
    """
    Parse a unified diff patch and return (line_number, diff_position, line_content)
    for every added line (lines starting with '+', excluding the '+++' file header).

    diff_position counts every line in the hunk (context, added, removed) from 1
    — this is the value GitHub review comments require.
    """
    results: list[tuple[int, int, str]] = []
    current_line = 0
    diff_pos = 0

    for raw_line in patch.splitlines():
        hunk_match = _HUNK_HEADER_RE.match(raw_line)
        if hunk_match:
            current_line = int(hunk_match.group(1)) - 1  # will be incremented on first line
            diff_pos = 0  # reset per hunk (GitHub counts from 1 per hunk)
            continue

        if raw_line.startswith('+++'):
            continue

        diff_pos += 1

        if raw_line.startswith('+'):
            current_line += 1
            content = raw_line[1:]  # strip leading '+'
            results.append((current_line, diff_pos, content))
        elif raw_line.startswith('-'):
            pass  # deleted lines don't advance the new-file line counter
        else:
            current_line += 1  # context line

    return results


def scan_files(files: list[dict]) -> list[Finding]:
    """
    Run all vulnerability detectors over the added lines in each PR file's patch.

    Args:
        files: list of dicts with keys 'filename' and 'patch' (unified diff string).
               Missing or empty patches are silently skipped.

    Returns:
        Deduplicated list of Findings sorted HIGH → MEDIUM → LOW, then by file/line.
    """
    findings: list[Finding] = []
    seen: set[tuple[str, int, str]] = set()  # (file_path, line_number, pattern_name)

    for file_info in files:
        filename = file_info.get("filename", "")
        patch = file_info.get("patch", "")

        if not patch:
            continue

        added_lines = _parse_added_lines(patch)

        for line_number, diff_pos, content in added_lines:
            for detector in ALL_DETECTORS:
                finding = detector(filename, line_number, diff_pos, content)
                if finding is None:
                    continue
                dedup_key = (filename, line_number, finding.pattern_name)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                findings.append(finding)

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.file_path, f.line_number))
    return findings
