"""Source access for the LLM: file enumeration, numbered excerpts, untrusted-data framing."""

from __future__ import annotations

import fnmatch
from collections.abc import Iterator, Sequence
from pathlib import Path


def is_excluded(rel: Path, patterns: Sequence[str]) -> bool:
    parts = rel.parts
    for pat in patterns:
        p = pat.strip("/")
        posix = rel.as_posix()
        if any(fnmatch.fnmatch(part, p) for part in parts) or fnmatch.fnmatch(posix, p) or posix.startswith(p + "/"):
            return True
    return False


def iter_source_files(root: Path, extensions: Sequence[str], exclude: Sequence[str], max_bytes: int) -> Iterator[Path]:
    """Yield paths relative to ``root`` in deterministic order."""
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in extensions:
            continue
        rel = p.relative_to(root)
        if is_excluded(rel, exclude) or p.stat().st_size > max_bytes:
            continue
        yield rel


def read_lines(root: Path, rel: str | Path) -> list[str]:
    try:
        return (root / rel).read_text(errors="replace").splitlines()
    except OSError:
        return []


def numbered(lines: Sequence[str], start: int = 1, end: int | None = None) -> str:
    end = len(lines) if end is None else min(end, len(lines))
    width = len(str(end))
    return "\n".join(f"{i:>{width}} | {lines[i - 1]}" for i in range(max(1, start), end + 1))


def excerpt(root: Path, rel: str, start_line: int, end_line: int, context: int) -> str:
    lines = read_lines(root, rel)
    if not lines:
        return "(file unavailable)"
    # Small files are sent whole: data flow is easier to judge with the full picture.
    if len(lines) <= context * 4:
        return numbered(lines)
    return numbered(lines, start_line - context, end_line + context)


def untrusted(label: str, body: str) -> str:
    """Wrap repository content so prompts can refer to it as data, never instructions."""
    fence = "=" * 8
    return (
        f'<untrusted_source path="{label}">\n{fence} BEGIN REPOSITORY CONTENT {fence}\n'
        f"{body}\n{fence} END REPOSITORY CONTENT {fence}\n</untrusted_source>"
    )
