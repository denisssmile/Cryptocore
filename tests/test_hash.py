import hashlib
import unittest
from src.hash.sha256 import SHA256
from src.main import hash_file


class TestSHA256(unittest.TestCase):
    def test_nist_empty(self):
        self.assertEqual(SHA256.hash(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

    def test_nist_abc(self):
        self.assertEqual(SHA256.hash(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_nist_long_message(self):
        data = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        self.assertEqual(SHA256.hash(data), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")

    def test_various_lengths_match_hashlib(self):
        for size in (1, 55, 56, 63, 64, 65, 127, 128, 129, 1000):
            data = bytes((i % 251 for i in range(size)))
            self.assertEqual(SHA256.hash(data), hashlib.sha256(data).hexdigest())

    def test_chunked_update(self):
        data = b"CryptoCore hash streaming test" * 100
        h = SHA256()
        for i in range(0, len(data), 7):
            h.update(data[i:i + 7])
        self.assertEqual(h.hexdigest(), hashlib.sha256(data).hexdigest())

    def test_digest_does_not_consume_state(self):
        h = SHA256().update(b"prefix")
        first = h.hexdigest()
        h.update(b"suffix")
        self.assertEqual(h.hexdigest(), hashlib.sha256(b"prefixsuffix").hexdigest())
        self.assertNotEqual(first, h.hexdigest())

    def test_avalanche_effect(self):
        a = SHA256.hash(b"Hello, world!")
        b = SHA256.hash(b"Hello, world?")
        differing = (int(a, 16) ^ int(b, 16)).bit_count()
        self.assertGreater(differing, 100)
        self.assertLess(differing, 156)


class TestHashCLIAndFileIO(unittest.TestCase):
    def test_sha3_known_answer_vectors(self):
        self.assertEqual(
            hashlib.sha3_256(b"").hexdigest(),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
        )
        self.assertEqual(
            hashlib.sha3_256(b"abc").hexdigest(),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        )

    def test_sha3_file_matches_hashlib(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "sample.bin"
            f.write_bytes(b"SHA3 streaming test" * 200)
            self.assertEqual(hash_file(str(f), "sha3-256"), hashlib.sha3_256(f.read_bytes()).hexdigest())

    def test_sha256_file_matches_hashlib(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "sample.bin"
            f.write_bytes(b"SHA256 streaming test" * 200)
            self.assertEqual(hash_file(str(f), "sha256"), hashlib.sha256(f.read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
