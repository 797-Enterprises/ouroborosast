"""First-party definitions of functions called on a finding's lines.

Triage judges sanitization from the code it is shown. A helper defined in another file
(``encoding.toHtmlEntities(req.query.name)``) is otherwise invisible, so the model can only
guess from its name and has to answer "unsure", and a genuine custom sanitizer never
reaches sanitizer discovery. This module finds the calls on the flagged lines and data-flow
steps, locates their definitions in the repository and returns bounded excerpts.

Lookup is deliberately lexical: a name is resolved first in the modules the file imports,
then anywhere in the repository. Names defined nowhere in the repository (library and
built-in calls) are skipped, which is what keeps sinks like ``res.send`` out.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .source import is_excluded, numbered, read_lines, untrusted

EXTENSIONS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".java", ".php", ".go", ".rb", ".kt", ".cs")
ALWAYS_EXCLUDE = ("node_modules", ".git", "vendor", "dist", "build", "*.min.js")
MAX_FILES = 8000
MAX_FILE_BYTES = 300_000
MAX_CALLEES = 4  # per triage call (one file's findings)
MAX_BODY_LINES = 60

_KEYWORDS = {
    "if", "for", "while", "switch", "catch", "return", "function", "typeof", "new", "await", "async",
    "require", "import", "super", "this", "def", "elif", "print", "lambda", "with", "assert",
}  # fmt: skip
_CALL = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*)\s*\(")
_CONST_REF = re.compile(r"\b([A-Z][A-Z0-9_]{2,})\b")
_IMPORT = re.compile(r"""(?:require\(\s*|from\s+)['"](\.{1,2}/[^'"]+)['"]""")


def _def_patterns(name: str) -> list[re.Pattern[str]]:
    n = re.escape(name)
    return [
        re.compile(rf"\bfunction\s*\*?\s*{n}\s*\("),  # function name(
        re.compile(
            rf"(?:^|[\s.,{{])['\"]?{n}['\"]?\s*[:=]\s*(?:async\s+)?function\b"
        ),  # name: function / x.name = function
        re.compile(rf"\b(?:const|let|var)\s+{n}\s*=\s*(?:async\s*)?(?:\([^)]*\)|[\w$]+)\s*=>"),  # const name = (...) =>
        re.compile(rf"^\s*(?:export\s+)?(?:async\s+)?def\s+{n}\s*\("),  # python
        re.compile(  # java / c# / kotlin-ish method declarations
            rf"^\s*(?:(?:public|private|protected|static|final|synchronized|abstract|override|internal)\s+)*"
            rf"(?!(?:return|new|await|else|throw|yield)\b)[\w<>\[\],?]+\s+{n}\s*\([^;]*\)\s*"
            rf"(?:throws\s+[\w.,\s]+)?\{{?\s*$"
        ),
        re.compile(rf"^\s*(?:public\s+|private\s+|protected\s+|static\s+)*function\s+{n}\s*\("),  # php
        re.compile(rf"^\s*func\s+(?:\([^)]*\)\s*)?{n}\s*\("),  # go
    ]


@dataclass(frozen=True)
class Definition:
    name: str
    path: str
    line: int
    body: str


@lru_cache(maxsize=8)
def _index(root: Path, exclude: tuple[str, ...]) -> tuple[str, ...]:
    files: list[str] = []
    patterns = (*ALWAYS_EXCLUDE, *exclude)
    for p in sorted(root.rglob("*")):
        if len(files) >= MAX_FILES:
            break
        if p.suffix.lower() not in EXTENSIONS or not p.is_file():
            continue
        rel = p.relative_to(root)
        try:
            if is_excluded(rel, patterns) or p.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        files.append(rel.as_posix())
    return tuple(files)


def _calls(lines: Sequence[str], numbers: set[int]) -> list[str]:
    names: list[str] = []
    for n in sorted(numbers):
        if 1 <= n <= len(lines):
            for m in _CALL.finditer(lines[n - 1]):
                name = m.group(1)
                if name not in _KEYWORDS and name not in names and len(name) > 2:
                    names.append(name)
    return names


def _imports(root: Path, path: str) -> list[str]:
    here = (root / path).parent
    out: list[str] = []
    for spec in _IMPORT.findall("\n".join(read_lines(root, path))):
        base = (here / spec).resolve()
        for cand in (base, *(base.with_name(base.name + e) for e in EXTENSIONS), base / "index.js", base / "index.ts"):
            try:
                rel = cand.relative_to(root.resolve()).as_posix()
            except ValueError:
                break
            if cand.is_file():
                out.append(rel)
                break
    return out


def _body(lines: list[str], start: int) -> str:
    """Definition excerpt: balanced braces from the def line, or the indented block (Python)."""
    end = min(len(lines), start + MAX_BODY_LINES - 1)
    first = lines[start - 1]
    if first.rstrip().endswith(":") and "{" not in first:  # python
        indent = len(first) - len(first.lstrip())
        for i in range(start + 1, end + 1):
            s = lines[i - 1]
            if s.strip() and len(s) - len(s.lstrip()) <= indent:
                end = i - 1
                break
    else:
        depth, opened = 0, False
        for i in range(start, end + 1):
            code = re.sub(r"(['\"`])(?:\\.|(?!\1).)*\1", "", lines[i - 1])  # drop string literals
            depth += code.count("{") - code.count("}")
            opened = opened or "{" in code
            if opened and depth <= 0:
                end = i
                break
    return numbered(lines, start, end)


def _constants(lines: list[str], body: str, def_line: int) -> str:
    """Module-level constants the definition reads (lookup tables, allow-lists), same file only."""
    out: list[str] = []
    for const in dict.fromkeys(_CONST_REF.findall(body)):
        pat = re.compile(
            rf"^\s*(?:export\s+)?(?:(?:const|let|var|final|static|private|public)\s+)*(?:[\w<>\[\]]+\s+)?{const}\s*="
        )
        for i, line in enumerate(lines, 1):
            if i != def_line and pat.search(line):
                out.append(_body(lines, i))
                break
        if len(out) >= 3:
            break
    return "\n...\n".join(out)


def find(name: str, root: Path, files: Sequence[str], prefer: Sequence[str]) -> Definition | None:
    pats = _def_patterns(name)
    for rel in (*prefer, *(f for f in files if f not in prefer)):
        lines = read_lines(root, rel)
        for i, line in enumerate(lines, 1):
            if name in line and any(p.search(line) for p in pats):
                body = _body(lines, i)
                consts = _constants(lines, body, i)
                return Definition(name, rel, i, f"{consts}\n...\n{body}" if consts else body)
    return None


def definitions(
    root: Path, path: str, line_numbers: set[int], exclude: Sequence[str] = (), limit: int = MAX_CALLEES
) -> list[Definition]:
    """First-party definitions of functions called on ``line_numbers`` of ``path``."""
    lines = read_lines(root, path)
    if not lines:
        return []
    files = _index(root.resolve(), tuple(exclude))
    prefer = [path, *_imports(root, path)]
    out: list[Definition] = []
    for name in _calls(lines, line_numbers):
        if (d := find(name, root, files, prefer)) is not None:
            out.append(d)
            if len(out) >= limit:
                break
    return out


def callee_context(
    root: Path, path: str, line_numbers: set[int], shown: tuple[int, int], exclude: Sequence[str] = ()
) -> str:
    """Prompt section with definitions of first-party functions called on ``line_numbers`` of ``path``.

    ``shown`` is the line range of ``path`` already in the prompt; definitions inside it are
    skipped. Returns "" when nothing resolves.
    """
    parts = [
        untrusted(f"{d.path} (definition of {d.name}, line {d.line})", d.body)
        for d in definitions(root, path, line_numbers, exclude, limit=MAX_CALLEES * 2)
        if not (d.path == path and shown[0] <= d.line <= shown[1])
    ][:MAX_CALLEES]
    if not parts:
        return ""
    return (
        "\n\nDefinitions of first-party functions called on the flagged lines (judge sanitization from these, "
        "not from the names):\n" + "\n".join(parts)
    )
