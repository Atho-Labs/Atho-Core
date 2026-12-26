from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import unittest
from urllib.parse import unquote


ROOT = pathlib.Path(__file__).resolve().parents[1]
DOC_FILES = [
    ROOT / "README.md",
    ROOT / "CONTRIBUTING.md",
    *sorted((ROOT / "docs").rglob("*.md")),
]
BASH_FENCE = re.compile(
    r"^[ \t]{0,3}```(?:bash|sh)[ \t]*\n(.*?)^[ \t]{0,3}```[ \t]*$",
    re.MULTILINE | re.DOTALL,
)
MARKDOWN_LINK = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
UNSAFE_PLACEHOLDER = re.compile(r"<(?:[A-Z][A-Z0-9_ -]*|hex|mnemonic words)>")


class DocumentationUsabilityTests(unittest.TestCase):
    def test_experimental_disclosure_uses_consistent_language(self) -> None:
        for path in (
            ROOT / "README.md",
            ROOT / "docs/README.md",
            ROOT / "docs/mainnet-readiness.md",
            ROOT / "docs/whitepaper/ATHO_WHITE_PAPER.md",
            ROOT / "docs/whitepaper/ATHO_TECHNICAL_SPECIFICATION.md",
        ):
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertIn("experimental software", path.read_text().lower())
        for path in DOC_FILES:
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertNotRegex(
                    path.read_text().lower(),
                    r"mainnet launch approval|mainnet approval|launch approval|"
                    r"not approved for (?:a )?real-value mainnet|"
                    r"not ready for (?:a )?real-value mainnet",
                )

    def test_fenced_code_blocks_are_balanced(self) -> None:
        for path in DOC_FILES:
            text = path.read_text(encoding="utf-8")
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertEqual(0, text.count("```") % 2, "unclosed fenced code block")

    def test_shell_examples_are_syntactically_copyable(self) -> None:
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("bash is required to validate Bash documentation examples")

        for path in DOC_FILES:
            text = path.read_text(encoding="utf-8")
            for index, command in enumerate(BASH_FENCE.findall(text), start=1):
                with self.subTest(path=path.relative_to(ROOT), block=index):
                    self.assertIsNone(
                        UNSAFE_PLACEHOLDER.search(command),
                        "use a quoted shell variable instead of an angle-bracket placeholder",
                    )
                    result = subprocess.run(
                        [bash, "-n"],
                        input=command,
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(0, result.returncode, result.stderr.strip())

    def test_local_markdown_links_resolve(self) -> None:
        for path in DOC_FILES:
            text = path.read_text(encoding="utf-8")
            for raw_target in MARKDOWN_LINK.findall(text):
                target = raw_target.strip()
                if target.startswith(("#", "http://", "https://", "mailto:")):
                    continue
                if target.startswith("<") and target.endswith(">"):
                    target = target[1:-1]
                target = unquote(target.split("#", 1)[0])
                if not target:
                    continue
                resolved = (path.parent / target).resolve()
                with self.subTest(path=path.relative_to(ROOT), target=target):
                    self.assertTrue(resolved.exists(), f"missing local documentation target: {target}")

    def test_every_current_document_is_linked_from_the_index(self) -> None:
        index = ROOT / "docs" / "index.md"
        linked_documents = set()
        for raw_target in MARKDOWN_LINK.findall(index.read_text(encoding="utf-8")):
            target = raw_target.strip()
            if target.startswith(("#", "http://", "https://", "mailto:")):
                continue
            if target.startswith("<") and target.endswith(">"):
                target = target[1:-1]
            target = unquote(target.split("#", 1)[0])
            if target.endswith(".md"):
                linked_documents.add((index.parent / target).resolve())

        expected = {
            path.resolve()
            for path in (ROOT / "docs").rglob("*.md")
            if path != index
        }
        self.assertEqual(expected, linked_documents)

    def test_manual_release_campaigns_are_documented_and_automated(self) -> None:
        testing_guide = (ROOT / "docs" / "testing.md").read_text(encoding="utf-8")
        readiness_workflow = (
            ROOT / ".github" / "workflows" / "production-readiness.yml"
        ).read_text(encoding="utf-8")
        campaign_tests = (
            "full_local_wallet_lifecycle_mines_sends_restarts_and_keeps_tip_synced",
            "wallet_recovery_campaign_100_of_100_per_word_count_and_network",
        )

        for test_name in campaign_tests:
            with self.subTest(test=test_name):
                self.assertIn(test_name, testing_guide)
                self.assertIn(test_name, readiness_workflow)


if __name__ == "__main__":
    unittest.main()
