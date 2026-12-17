import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAIN = ROOT / "src" / "main.py"


class TestDigestCLI(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(MAIN), "dgst", *args],
                              cwd=ROOT, capture_output=True, text=True)

    def test_sha256_stdout_format(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "abc.txt"
            f.write_bytes(b"abc")
            result = self.run_cli("--algorithm", "sha256", "--input", str(f))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), f"{hashlib.sha256(b'abc').hexdigest()} {f}")

    def test_sha3_output_file(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "in.bin"
            out = Path(td) / "hash.txt"
            f.write_bytes(b"abc")
            result = self.run_cli("--algorithm", "sha3-256", "--input", str(f), "--output", str(out))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(out.read_text().strip(), f"{hashlib.sha3_256(b'abc').hexdigest()} {f}")
            self.assertEqual(result.stdout, "")

    def test_missing_file_error(self):
        result = self.run_cli("--algorithm", "sha256", "--input", "missing_hash_input.dat")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("не найден", result.stderr.lower())

    def test_encryption_cli_still_works_parser(self):
        result = subprocess.run([sys.executable, str(MAIN), "--help"],
                                cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("--mode", result.stdout)


if __name__ == "__main__":
    unittest.main()
