import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from src.main import encryption_main


class TestAEADCLI(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.plain = self.root / "plain.bin"
        self.encrypted = self.root / "encrypted.bin"
        self.decrypted = self.root / "decrypted.bin"
        self.plain.write_bytes(b"CryptoCore Sprint 6 authenticated encryption")
        self.key = "000102030405060708090a0b0c0d0e0f"

    def run_cli(self, args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = encryption_main(args)
        return code, stdout.getvalue(), stderr.getvalue()

    def args(self, mode, operation, input_path, output_path, aad="aabbccddeeff"):
        return ["--algorithm", "aes", "--mode", mode, operation, "--key", self.key,
                "--input", str(input_path), "--output", str(output_path), "--aad", aad]

    def test_gcm_encrypt_decrypt(self):
        code, _, error = self.run_cli(self.args("gcm", "--encrypt", self.plain, self.encrypted))
        self.assertEqual(code, 0, error)
        self.assertEqual(self.encrypted.stat().st_size, 12 + self.plain.stat().st_size + 16)
        code, _, error = self.run_cli(self.args("gcm", "--decrypt", self.encrypted, self.decrypted))
        self.assertEqual(code, 0, error)
        self.assertEqual(self.decrypted.read_bytes(), self.plain.read_bytes())

    def test_wrong_aad_does_not_create_plaintext_file(self):
        self.run_cli(self.args("gcm", "--encrypt", self.plain, self.encrypted))
        args = self.args("gcm", "--decrypt", self.encrypted, self.decrypted, aad="deadbeef")
        code, _, error = self.run_cli(args)
        self.assertEqual(code, 1)
        self.assertIn("Authentication failed", error)
        self.assertFalse(self.decrypted.exists())

    def test_etm_encrypt_decrypt(self):
        code, _, error = self.run_cli(self.args("etm", "--encrypt", self.plain, self.encrypted))
        self.assertEqual(code, 0, error)
        code, _, error = self.run_cli(self.args("etm", "--decrypt", self.encrypted, self.decrypted))
        self.assertEqual(code, 0, error)
        self.assertEqual(self.decrypted.read_bytes(), self.plain.read_bytes())


if __name__ == "__main__":
    unittest.main()
