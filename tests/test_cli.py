import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
MAIN = PROJECT_ROOT / "src" / "main.py"


class TestGeneratedKeyCLI(unittest.TestCase):
    def test_encrypt_without_key_then_decrypt_with_printed_key(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            source = temp / "plain.txt"
            encrypted = temp / "cipher.bin"
            decrypted = temp / "restored.txt"
            original = b"CryptoCore Sprint 3 automatic key test"
            source.write_bytes(original)

            enc = subprocess.run(
                [sys.executable, str(MAIN), "--algorithm", "aes", "--mode", "ctr",
                 "--encrypt", "--input", str(source), "--output", str(encrypted)],
                cwd=PROJECT_ROOT, capture_output=True, text=True,
            )
            self.assertEqual(enc.returncode, 0, enc.stderr)
            match = re.search(r"Generated random key: ([0-9a-f]{32})", enc.stdout)
            self.assertIsNotNone(match, enc.stdout)
            key = match.group(1)

            dec = subprocess.run(
                [sys.executable, str(MAIN), "--algorithm", "aes", "--mode", "ctr",
                 "--decrypt", "--key", key, "--input", str(encrypted),
                 "--output", str(decrypted)],
                cwd=PROJECT_ROOT, capture_output=True, text=True,
            )
            self.assertEqual(dec.returncode, 0, dec.stderr)
            self.assertEqual(decrypted.read_bytes(), original)

    def test_decryption_requires_key(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "cipher.bin"
            source.write_bytes(b"anything")
            result = subprocess.run(
                [sys.executable, str(MAIN), "--algorithm", "aes", "--mode", "ecb",
                 "--decrypt", "--input", str(source)],
                cwd=PROJECT_ROOT, capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--key", result.stderr)


if __name__ == "__main__":
    unittest.main()
