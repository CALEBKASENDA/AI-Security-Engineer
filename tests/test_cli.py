import tempfile
import unittest
from pathlib import Path

from security_engine.cli import (
    detect_stack, inventory, scan_history, scan_worktree, static_checks,
)


class ScannerTests(unittest.TestCase):
    def test_detects_aws_key_without_printing_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config.py").write_text('AWS = "AKIAABCDEFGHIJKLMNOP"')
            findings = scan_worktree(root)
            self.assertTrue(any("AWS access key" in f.evidence for f in findings))
            self.assertNotIn("AKIAABCDEFGHIJKLMNOP", str(findings))

    def test_flags_public_secret_variable_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config.ts").write_text(
                'const NEXT_PUBLIC_API_KEY = process.env.NEXT_PUBLIC_API_KEY;'
            )
            findings = scan_worktree(root)
            self.assertTrue(any(
                f.check == "Client-exposed environment variable" for f in findings
            ))

    def test_detects_framework_from_package_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text(
                '{"dependencies":{"next":"15.0.0","react":"19.0.0"}}'
            )
            stack = detect_stack(root)
            self.assertIn("Next.js", stack["frameworks"])
            self.assertIn("React", stack["frameworks"])

    def test_flags_unsafe_html_sink_as_needs_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "view.jsx").write_text("node.innerHTML = userInput")
            findings = static_checks(root)
            self.assertTrue(any(
                f.check == "Potential unsafe HTML sink"
                and f.status == "NEEDS-VERIFICATION" for f in findings
            ))

    def test_missing_env_example_is_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            findings = inventory(Path(tmp), {"manifests": []})
            self.assertTrue(any(
                f.check == "Environment template" and f.status == "PARTIAL"
                for f in findings
            ))

    def test_history_scan_finds_secret_even_after_file_deletion(self):
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def git(*args):
                return subprocess.run(
                    ["git", "-C", str(root), *args],
                    check=True, capture_output=True, text=True,
                )
            git("init")
            git("config", "user.email", "security-test@example.invalid")
            git("config", "user.name", "Security Test")
            secret_file = root / "old-config.py"
            secret_file.write_text('KEY = "AKIAABCDEFGHIJKLMNOP"')
            git("add", "old-config.py")
            git("commit", "-m", "add temporary credential fixture")
            secret_file.unlink()
            git("add", "-A")
            git("commit", "-m", "remove temporary credential fixture")
            findings, note = scan_history(root)
            self.assertTrue(any(f.severity == "CRITICAL" for f in findings))
            self.assertNotIn("AKIAABCDEFGHIJKLMNOP", str(findings))
            self.assertIn("commits", note)

    def test_history_scan_handles_non_git_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            findings, note = scan_history(Path(tmp))
            self.assertEqual(findings, [])
            self.assertIn("unavailable", note.lower())


if __name__ == "__main__":
    unittest.main()
