#!/usr/bin/env python3
"""Stage repository Markdown into _docs_src/ for MkDocs Material builds."""
from __future__ import annotations

import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "_docs_src"
REPO_BLOB = "https://github.com/Danix29/pqc-notes/blob/main"

_CALLOUT_MAP = {
    "NOTE": "note",
    "WARNING": "warning",
    "IMPORTANT": "info",
    "TIP": "tip",
}
_CALLOUT_START_RE = re.compile(r"^>\s*\[!(NOTE|WARNING|IMPORTANT|TIP)\]\s*$")
_QUOTE_LINE_RE = re.compile(r"^> ?(.*)$")

_KATEX_JS = """\
document$.subscribe(({ body }) => {
  renderMathInElement(body, {
    delimiters: [
      { left: "$$", right: "$$", display: true },
      { left: "$", right: "$", display: false },
      { left: "\\\\(", right: "\\\\)", display: false },
      { left: "\\\\[", right: "\\\\]", display: true }
    ],
  })
})
"""


def convert_callouts(text: str) -> str:
    lines = text.splitlines()
    out: list[str] = []
    i = 0
    while i < len(lines):
        m = _CALLOUT_START_RE.match(lines[i])
        if not m:
            out.append(lines[i])
            i += 1
            continue
        kind = _CALLOUT_MAP[m.group(1)]
        out.append(f"!!! {kind}")
        i += 1
        while i < len(lines):
            qm = _QUOTE_LINE_RE.match(lines[i])
            if not qm:
                break
            body_line = qm.group(1)
            out.append(f"    {body_line}" if body_line else "")
            i += 1
        if i < len(lines) and lines[i].strip() != "":
            out.append("")
    return "\n".join(out) + "\n"


def normalize_display_math(text: str) -> str:
    """Ensure standalone $$...$$ lines have blank lines around them for arithmatex."""
    lines = text.splitlines()
    out: list[str] = []
    in_fence = False
    for idx, line in enumerate(lines):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            out.append(line)
            continue
        if not in_fence and re.match(r"^\s*\$\$.*\$\$\s*$", line):
            if out and out[-1].strip() != "":
                out.append("")
            out.append(line.strip())
            if idx + 1 < len(lines) and lines[idx + 1].strip() != "":
                out.append("")
            continue
        out.append(line)
    return "\n".join(out) + "\n"


def rewrite_links(text: str, *, is_index: bool) -> str:
    if is_index:
        text = text.replace("(LICENSE)", f"({REPO_BLOB}/LICENSE)")
        text = text.replace("(CITATION.cff)", f"({REPO_BLOB}/CITATION.cff)")
        text = text.replace("(references.bib)", f"({REPO_BLOB}/references.bib)")
        text = text.replace(
            "(scripts/verify_sizes.py)", f"({REPO_BLOB}/scripts/verify_sizes.py)"
        )
    else:
        text = text.replace("(../README.md)", "(../index.md)")
        text = text.replace("(README.md)", "(index.md)")
        text = text.replace("(references.bib)", f"({REPO_BLOB}/references.bib)")
        text = text.replace(
            "(../scripts/verify_sizes.py)", f"({REPO_BLOB}/scripts/verify_sizes.py)"
        )
    return text


def main() -> int:
    if OUT.exists():
        shutil.rmtree(OUT)
    (OUT / "notes").mkdir(parents=True)
    (OUT / "docs").mkdir(parents=True)
    (OUT / "javascripts").mkdir(parents=True)

    shutil.copy2(ROOT / "docs" / "social-preview.png", OUT / "docs" / "social-preview.png")
    (OUT / "javascripts" / "katex.js").write_text(_KATEX_JS, encoding="utf-8")

    index_md = (ROOT / "README.md").read_text(encoding="utf-8")
    index_md = rewrite_links(normalize_display_math(convert_callouts(index_md)), is_index=True)
    (OUT / "index.md").write_text(index_md, encoding="utf-8")

    glossary_md = (ROOT / "glossary.md").read_text(encoding="utf-8")
    glossary_md = rewrite_links(
        normalize_display_math(convert_callouts(glossary_md)), is_index=False
    )
    (OUT / "glossary.md").write_text(glossary_md, encoding="utf-8")

    for note in sorted((ROOT / "notes").glob("*.md")):
        content = note.read_text(encoding="utf-8")
        content = rewrite_links(
            normalize_display_math(convert_callouts(content)), is_index=False
        )
        (OUT / "notes" / note.name).write_text(content, encoding="utf-8")

    print(f"Staged MkDocs sources in {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
