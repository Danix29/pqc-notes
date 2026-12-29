"""Unit and hygiene tests for pqc-notes documentation, staging script, and BibTeX."""
from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from build_docs import convert_callouts, normalize_display_math, rewrite_links

_MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")
_MERMAID_RE = re.compile(r"```mermaid\n(.*?)```", re.DOTALL)


class BuildDocsTests(unittest.TestCase):
    def test_convert_callouts(self) -> None:
        src = "> [!NOTE]\n> Hello world.\n>\n> Second paragraph.\n\nNext.\n"
        out = convert_callouts(src)
        self.assertIn("!!! note", out)
        self.assertIn("    Hello world.", out)
        self.assertIn("    Second paragraph.", out)

    def test_normalize_display_math_unindents(self) -> None:
        src = "- bullet\n  $$a + b = c$$\nnext\n"
        out = normalize_display_math(src)
        self.assertIn("\n\n$$a + b = c$$\n\nnext\n", out)

    def test_rewrite_links(self) -> None:
        idx = rewrite_links("[G](glossary.md) [B](references.bib)", is_index=True)
        self.assertIn("(glossary.md)", idx)
        self.assertIn("blob/main/references.bib", idx)
        note = rewrite_links("[Idx](../README.md) [G](../glossary.md)", is_index=False)
        self.assertIn("(../index.md)", note)
        self.assertIn("(../glossary.md)", note)


class RepoHygieneTests(unittest.TestCase):
    def test_notes_have_last_verified_and_clean_mermaid(self) -> None:
        notes = sorted((ROOT / "notes").glob("*.md"))
        self.assertGreaterEqual(len(notes), 6)
        for note in notes:
            text = note.read_text(encoding="utf-8")
            with self.subTest(note=note.name):
                self.assertIn("Last verified:", text)
                for block in _MERMAID_RE.findall(text):
                    self.assertNotIn("<br/>", block)
                    self.assertNotIn("<br>", block)

    def test_local_markdown_links_resolve(self) -> None:
        files = [ROOT / "README.md", ROOT / "glossary.md", *sorted((ROOT / "notes").glob("*.md"))]
        for path in files:
            text = path.read_text(encoding="utf-8")
            for target in _MD_LINK_RE.findall(text):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (path.parent / target).resolve()
                with self.subTest(file=path.name, target=target):
                    self.assertTrue(resolved.exists(), f"broken link {target} in {path.name}")

    def test_bibtex_entries_balanced(self) -> None:
        bib = (ROOT / "references.bib").read_text(encoding="utf-8")
        self.assertEqual(bib.count("{"), bib.count("}"))
        entries = re.findall(r"@\w+\{([^,]+),", bib)
        self.assertGreaterEqual(len(entries), 12)
        self.assertEqual(len(entries), len(set(entries)), "duplicate BibTeX keys")


if __name__ == "__main__":
    unittest.main()
