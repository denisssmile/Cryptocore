"""Selected AES-128 known-answer vectors from NIST SP 800-38A."""
import unittest
from src.modes.classic import (
    encrypt_ecb, encrypt_cbc, encrypt_cfb, encrypt_ofb, encrypt_ctr,
)

KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
PLAINTEXT = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")


class TestNISTAES128Vectors(unittest.TestCase):
    def test_ecb_first_block(self):
        self.assertEqual(encrypt_ecb(PLAINTEXT, KEY)[:16].hex(),
                         "3ad77bb40d7a3660a89ecaf32466ef97")

    def test_cbc_first_block(self):
        self.assertEqual(encrypt_cbc(PLAINTEXT, KEY, IV)[:16].hex(),
                         "7649abac8119b246cee98e9b12e9197d")

    def test_cfb128_first_block(self):
        self.assertEqual(encrypt_cfb(PLAINTEXT, KEY, IV)[:16].hex(),
                         "3b3fd92eb72dad20333449f8e83cfb4a")

    def test_ofb_first_block(self):
        self.assertEqual(encrypt_ofb(PLAINTEXT, KEY, IV)[:16].hex(),
                         "3b3fd92eb72dad20333449f8e83cfb4a")

    def test_ctr_first_block(self):
        counter = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
        self.assertEqual(encrypt_ctr(PLAINTEXT, KEY, counter)[:16].hex(),
                         "874d6191b620e3261bef6864990db6ce")


if __name__ == "__main__":
    unittest.main()
