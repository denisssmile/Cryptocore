import unittest

from src.main import (
    add_padding, decrypt_data, decrypt_ecb, encrypt_data, encrypt_ecb,
    parse_iv, parse_key, remove_padding,
)

KEY = parse_key("000102030405060708090a0b0c0d0e0f")
IV = parse_iv("AABBCCDDEEFF00112233445566778899")
MODES = ("ecb", "cbc", "cfb", "ofb", "ctr")


class TestCryptoCore(unittest.TestCase):
    def test_ecb_round_trip(self):
        for original in (b"", b"Hello CryptoCore!", bytes(range(256))):
            self.assertEqual(decrypt_ecb(encrypt_ecb(original, KEY), KEY), original)

    def test_all_modes_round_trip(self):
        for mode in MODES:
            for original in (b"", b"short", b"0123456789abcdef", bytes(range(255))):
                with self.subTest(mode=mode, size=len(original)):
                    encrypted, _ = encrypt_data(original, KEY, mode, IV if mode != "ecb" else None)
                    decrypted = decrypt_data(encrypted, KEY, mode)
                    self.assertEqual(decrypted, original)

    def test_explicit_iv_decryption_for_openssl_style_ciphertext(self):
        for mode in ("cbc", "cfb", "ofb", "ctr"):
            encrypted_with_prefix, _ = encrypt_data(b"interoperability", KEY, mode, IV)
            ciphertext_without_prefix = encrypted_with_prefix[16:]
            self.assertEqual(decrypt_data(ciphertext_without_prefix, KEY, mode, IV), b"interoperability")

    def test_stream_modes_do_not_pad(self):
        for mode in ("cfb", "ofb", "ctr"):
            encrypted, _ = encrypt_data(b"abc", KEY, mode, IV)
            self.assertEqual(len(encrypted), 19)  # 16-byte IV + 3 bytes ciphertext

    def test_iv_validation(self):
        with self.assertRaises(ValueError):
            parse_iv("abcd")

    def test_short_iv_file(self):
        with self.assertRaises(ValueError):
            decrypt_data(b"too short", KEY, "cbc")

    def test_padding_validation(self):
        with self.assertRaises(ValueError):
            remove_padding(b"A" * 15 + b"\x00")

    def test_invalid_key(self):
        with self.assertRaises(ValueError):
            parse_key("1234")


if __name__ == "__main__":
    unittest.main()
