import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from src.main import dgst_main


class TestHMACCLI(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.message = self.root / "message.txt"
        self.expected = self.root / "expected_hmac.txt"
        self.message.write_bytes(b"CryptoCore Sprint 5 test")
        self.key = "00112233445566778899aabbccddeeff"

    def run_cli(self, args):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = dgst_main(args)
        return code, stdout.getvalue(), stderr.getvalue()

    def base_args(self):
        return ["--algorithm", "sha256", "--hmac", "--key", self.key,
                "--input", str(self.message)]

    def test_generate_and_verify(self):
        code, output, error = self.run_cli(
            self.base_args() + ["--output", str(self.expected)]
        )
        self.assertEqual(code, 0, error)
        self.assertTrue(self.expected.exists())
        self.assertIn("message.txt", self.expected.read_text(encoding="utf-8"))

        code, output, error = self.run_cli(
            self.base_args() + ["--verify", str(self.expected)]
        )
        self.assertEqual(code, 0, error)
        self.assertIn("[OK] HMAC verification successful", output)

    def test_wrong_key_fails(self):
        self.run_cli(self.base_args() + ["--output", str(self.expected)])
        args = ["--algorithm", "sha256", "--hmac", "--key", "ff",
                "--input", str(self.message), "--verify", str(self.expected)]
        code, output, error = self.run_cli(args)
        self.assertEqual(code, 1)
        self.assertIn("HMAC verification failed", error)

    def test_modified_file_fails(self):
        self.run_cli(self.base_args() + ["--output", str(self.expected)])
        self.message.write_bytes(b"modified content")
        code, output, error = self.run_cli(
            self.base_args() + ["--verify", str(self.expected)]
        )
        self.assertEqual(code, 1)
        self.assertIn("HMAC verification failed", error)

    def test_hmac_requires_key(self):
        args = ["--algorithm", "sha256", "--hmac", "--input", str(self.message)]
        code, output, error = self.run_cli(args)
        self.assertEqual(code, 1)
        self.assertIn("--key", error)


if __name__ == "__main__":
    unittest.main()
