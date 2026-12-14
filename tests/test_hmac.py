import hashlib
import hmac as stdlib_hmac
import unittest

from src.mac.hmac import HMAC


class TestHMAC(unittest.TestCase):
    def test_rfc4231_case1(self):
        key = bytes.fromhex("0b" * 20)
        self.assertEqual(
            HMAC(key).compute(b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        )

    def test_rfc4231_case2(self):
        self.assertEqual(
            HMAC(b"Jefe").compute(b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        )

    def test_rfc4231_case3(self):
        self.assertEqual(
            HMAC(bytes.fromhex("aa" * 20)).compute(bytes.fromhex("dd" * 50)),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        )

    def test_rfc4231_case4(self):
        key = bytes(range(1, 26))
        self.assertEqual(
            HMAC(key).compute(bytes.fromhex("cd" * 50)),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
        )

    def test_key_lengths(self):
        for key in (b"a" * 16, b"a" * 64, b"a" * 100):
            self.assertEqual(
                HMAC(key).compute(b"message"),
                stdlib_hmac.new(key, b"message", hashlib.sha256).hexdigest(),
            )

    def test_empty_message(self):
        key = b"key"
        self.assertEqual(
            HMAC(key).compute(b""),
            stdlib_hmac.new(key, b"", hashlib.sha256).hexdigest(),
        )

    def test_incremental_chunks(self):
        mac = HMAC(b"key")
        mac.update(b"one").update(b"two").update(b"three")
        self.assertEqual(
            mac.hexdigest(),
            stdlib_hmac.new(b"key", b"onetwothree", hashlib.sha256).hexdigest(),
        )


if __name__ == "__main__":
    unittest.main()
