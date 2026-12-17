import unittest
import hashlib
from src.kdf.pbkdf2 import pbkdf2_hmac_sha256
from src.kdf.hkdf import derive_key

class TestPBKDF2(unittest.TestCase):
    def test_rfc6070_sha256_vectors(self):
        # PBKDF2-HMAC-SHA256 reference values (also checked against hashlib).
        for password, salt, rounds, length in [
            (b"password", b"salt", 1, 20),
            (b"password", b"salt", 2, 20),
            (b"password", b"salt", 4096, 20),
            (b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, 25),
        ]:
            self.assertEqual(pbkdf2_hmac_sha256(password, salt, rounds, length),
                             hashlib.pbkdf2_hmac("sha256", password, salt, rounds, length))
    def test_sha256_known_answer(self):
        self.assertEqual(pbkdf2_hmac_sha256(b"password", b"salt", 1, 20).hex(),
                         "120fb6cffcf8b32c43e7225256c4f837a86548c9")

    def test_lengths_and_string_password(self):
        for length in range(1, 101):
            self.assertEqual(len(pbkdf2_hmac_sha256("pass", b"salt", 2, length)), length)
    def test_invalid_parameters(self):
        for rounds, length in [(0, 32), (-1, 32), (1, 0), (1, -2)]:
            with self.assertRaises(ValueError): pbkdf2_hmac_sha256(b"p", b"s", rounds, length)

class TestKeyHierarchy(unittest.TestCase):
    def test_deterministic_and_context_separated(self):
        master=b"m"*32
        self.assertEqual(derive_key(master,"encryption",32), derive_key(master,"encryption",32))
        self.assertNotEqual(derive_key(master,"encryption",32), derive_key(master,"authentication",32))
    def test_arbitrary_length(self):
        self.assertEqual(len(derive_key(b"master", "purpose", 73)),73)

if __name__ == "__main__": unittest.main()
