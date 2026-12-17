import unittest

from src.modes.gcm import encrypt, decrypt
from src.aead.etm import encrypt as etm_encrypt, decrypt as etm_decrypt


class TestAESGCM(unittest.TestCase):
    KEY = bytes(16)
    NONCE = bytes(12)

    def test_nist_empty_vector(self):
        nonce, ciphertext, tag = encrypt(b"", self.KEY, self.NONCE)
        self.assertEqual(ciphertext, b"")
        self.assertEqual(tag.hex(), "58e2fccefa7e3061367f1d57a4e7455a")
        self.assertEqual(decrypt(ciphertext, tag, self.KEY, nonce), b"")

    def test_nist_one_block_vector(self):
        nonce, ciphertext, tag = encrypt(bytes(16), self.KEY, self.NONCE)
        self.assertEqual(ciphertext.hex(), "0388dace60b6a392f328c2b971b2fe78")
        self.assertEqual(tag.hex(), "ab6e47d42cec13bdf53a67b21257bddf")
        self.assertEqual(decrypt(ciphertext, tag, self.KEY, nonce), bytes(16))

    def test_round_trip_with_aad_and_partial_block(self):
        key = bytes(range(16))
        nonce, ciphertext, tag = encrypt(b"CryptoCore GCM test!", key, aad=b"header-data")
        self.assertEqual(decrypt(ciphertext, tag, key, nonce, b"header-data"), b"CryptoCore GCM test!")

    def test_aad_tampering_fails(self):
        nonce, ciphertext, tag = encrypt(b"secret", self.KEY, self.NONCE, b"right")
        with self.assertRaisesRegex(ValueError, "Authentication failed"):
            decrypt(ciphertext, tag, self.KEY, nonce, b"wrong")

    def test_ciphertext_and_tag_tampering_fail(self):
        nonce, ciphertext, tag = encrypt(b"secret", self.KEY, self.NONCE)
        with self.assertRaises(ValueError):
            decrypt(bytes([ciphertext[0] ^ 1]) + ciphertext[1:], tag, self.KEY, nonce)
        with self.assertRaises(ValueError):
            decrypt(ciphertext, bytes([tag[0] ^ 1]) + tag[1:], self.KEY, nonce)

    def test_non_96_bit_nonce(self):
        nonce, ciphertext, tag = encrypt(b"other nonce length", self.KEY, b"nonce-which-is-not-12")
        self.assertEqual(decrypt(ciphertext, tag, self.KEY, nonce), b"other nonce length")

    def test_1000_random_nonces_are_unique(self):
        nonces = {encrypt(b"", self.KEY)[0] for _ in range(1000)}
        self.assertEqual(len(nonces), 1000)


class TestEncryptThenMAC(unittest.TestCase):
    def test_round_trip(self):
        key = bytes(range(16))
        nonce, ciphertext, tag = etm_encrypt(b"payload", key, b"metadata")
        self.assertEqual(etm_decrypt(ciphertext, tag, key, nonce, b"metadata"), b"payload")

    def test_authentication_before_decryption(self):
        key = bytes(range(16))
        nonce, ciphertext, tag = etm_encrypt(b"payload", key, b"metadata")
        with self.assertRaisesRegex(ValueError, "Authentication failed"):
            etm_decrypt(ciphertext, tag, key, nonce, b"changed")

    def test_nonce_tampering_is_detected(self):
        key = bytes(range(16))
        nonce, ciphertext, tag = etm_encrypt(b"payload", key, b"metadata")
        changed_nonce = bytes([nonce[0] ^ 1]) + nonce[1:]
        with self.assertRaisesRegex(ValueError, "Authentication failed"):
            etm_decrypt(ciphertext, tag, key, changed_nonce, b"metadata")

    def test_malformed_tag_is_rejected(self):
        key = bytes(range(16))
        nonce, ciphertext, tag = etm_encrypt(b"payload", key)
        with self.assertRaisesRegex(ValueError, "tag must be exactly 32"):
            etm_decrypt(ciphertext, tag[:-1], key, nonce)


decrypt_etm = etm_decrypt

if __name__ == "__main__":
    unittest.main()
