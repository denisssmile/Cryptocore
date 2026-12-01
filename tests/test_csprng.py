import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.csprng import generate_random_bytes


class TestCSPRNG(unittest.TestCase):
    def test_requested_length(self):
        for size in (0, 1, 16, 1024):
            self.assertEqual(len(generate_random_bytes(size)), size)

    def test_invalid_length(self):
        for value in (-1, 1.5, "16", True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                generate_random_bytes(value)

    def test_os_random_failure_has_actionable_error(self):
        with patch("src.csprng.os.urandom", side_effect=OSError("system error")):
            with self.assertRaisesRegex(RuntimeError, "Не удалось получить"):
                generate_random_bytes(16)

    def test_1000_generated_keys_are_unique(self):
        keys = [generate_random_bytes(16) for _ in range(1000)]
        self.assertEqual(len(set(keys)), 1000)

    def test_basic_bit_distribution(self):
        # A broad sanity check, not a substitute for NIST STS.
        sample = generate_random_bytes(128 * 1000)
        ones = sum(byte.bit_count() for byte in sample)
        total_bits = len(sample) * 8
        ratio = ones / total_bits
        self.assertGreaterEqual(ratio, 0.45)
        self.assertLessEqual(ratio, 0.55)


if __name__ == "__main__":
    unittest.main()
