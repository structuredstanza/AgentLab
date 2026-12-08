#!/usr/bin/env python3
"""Shared Markdown discovery and fence-skipping helpers for link checkers."""
from __future__ import annotations

import os
import re
import subprocess
import sys

# [text](target) for body links (not images) and ![alt](target) for images.
MD_LINK = re.compile(r"(?<!\!)\[[^\]]*\]\(([^)\s]+)")
MD_IMAGE = re.compile(r"!\[[^\]]*\]\(([^)\s]+)")

SCOPE_PREFIXES = ("m1nervac0nsole/", ".github/", "deployment/", "tests/")
ROOT_DOCS = ("README.md", "AGENTS.md")


def in_scope(path: str) -> bool:
    return path in ROOT_DOCS or path.startswith(SCOPE_PREFIXES)


def tracked_markdown_files(root: str) -> list[str]:
    """Return sorted tracked, non-deleted Markdown paths within repository scope."""
    try:
        tracked = {
            p
            for p in subprocess.check_output(["git", "ls-files", "."], cwd=root, text=True).splitlines()
            if in_scope(p)
        }
        deleted = {
            p
            for p in subprocess.check_output(["git", "ls-files", "--deleted", "."], cwd=root, text=True).splitlines()
            if in_scope(p)
        }
    except Exception:
        tracked = set()
        for dirpath, _, filenames in os.walk(root):
            if "/.git" in dirpath or "/node_modules" in dirpath:
                continue
            for f in filenames:
                rel = os.path.relpath(os.path.join(dirpath, f), root).replace(os.sep, "/")
                if in_scope(rel):
                    tracked.add(rel)
        deleted = set()
    for path in sorted(p for p in deleted if p.endswith(".md")):
        print(f"note: tracked but deleted from worktree, not scanned: {path}", file=sys.stderr)
    return sorted(f for f in tracked - deleted if f.endswith(".md"))


def iter_non_fenced_lines(path: str):
    """Yield (lineno, line) pairs outside fenced ``` or ~~~ code blocks."""
    in_fence = False
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for lineno, line in enumerate(fh, 1):
            stripped = line.lstrip()
            if stripped.startswith("```") or stripped.startswith("~~~"):
                in_fence = not in_fence
                continue
            if not in_fence:
                yield lineno, line
