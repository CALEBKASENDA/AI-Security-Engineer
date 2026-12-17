import tempfile
import unittest
from pathlib import Path

from security_engine.cli import scan_worktree, scan_git_history, env_inventory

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
            (root / "config.ts").write_text('const NEXT_PUBLIC_API_KEY = process.env.NEXT_PUBLIC_API_KEY;')
            findings = scan_worktree(root)
            self.assertTrue(any(f.check == "Client-exposed environment variable" for f in findings))

    def test_missing_env_example_is_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            findings = env_inventory(Path(tmp))
            self.assertTrue(any(f.check == "Environment template" and f.status == "PARTIAL" for f in findings))

if __name__ == "__main__":
    unittest.main()
