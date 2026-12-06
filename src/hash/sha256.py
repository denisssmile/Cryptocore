"""Pure-Python SHA-256 implementation (FIPS 180-4).

Supports incremental hashing with update(), so input can be supplied in chunks.
This is an educational implementation and is not optimized for performance.
"""

_MASK = 0xFFFFFFFF

_INITIAL_STATE = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

_ROUND_CONSTANTS = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


def _rotate_right(value: int, bits: int) -> int:
    return ((value >> bits) | (value << (32 - bits))) & _MASK


class SHA256:
    """Incremental SHA-256 hash calculator."""

    block_size = 64
    digest_size = 32

    def __init__(self):
        self._state = list(_INITIAL_STATE)
        self._buffer = bytearray()
        self._total_bytes = 0

    def _process_block(self, block: bytes) -> None:
        if len(block) != self.block_size:
            raise ValueError("SHA-256 block must be exactly 64 bytes")

        words = [
            int.from_bytes(block[i:i + 4], "big")
            for i in range(0, 64, 4)
        ]

        for i in range(16, 64):
            x = words[i - 15]
            y = words[i - 2]
            s0 = _rotate_right(x, 7) ^ _rotate_right(x, 18) ^ (x >> 3)
            s1 = _rotate_right(y, 17) ^ _rotate_right(y, 19) ^ (y >> 10)
            words.append((words[i - 16] + s0 + words[i - 7] + s1) & _MASK)

        a, b, c, d, e, f, g, h = self._state

        for i in range(64):
            sum1 = _rotate_right(e, 6) ^ _rotate_right(e, 11) ^ _rotate_right(e, 25)
            choose = (e & f) ^ ((~e) & g)
            temp1 = (h + sum1 + choose + _ROUND_CONSTANTS[i] + words[i]) & _MASK

            sum0 = _rotate_right(a, 2) ^ _rotate_right(a, 13) ^ _rotate_right(a, 22)
            majority = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (sum0 + majority) & _MASK

            h = g
            g = f
            f = e
            e = (d + temp1) & _MASK
            d = c
            c = b
            b = a
            a = (temp1 + temp2) & _MASK

        self._state = [
            (old + new) & _MASK
            for old, new in zip(self._state, (a, b, c, d, e, f, g, h))
        ]

    def update(self, message: bytes):
        """Add bytes to the current hash calculation; returns self."""
        if not isinstance(message, (bytes, bytearray, memoryview)):
            raise TypeError("SHA256.update() expects bytes-like data")

        data = bytes(message)
        self._total_bytes += len(data)
        self._buffer.extend(data)

        while len(self._buffer) >= self.block_size:
            block = bytes(self._buffer[:self.block_size])
            del self._buffer[:self.block_size]
            self._process_block(block)

        return self

    def digest(self) -> bytes:
        """Return the 32-byte digest without changing this object."""
        copy = SHA256()
        copy._state = self._state.copy()
        copy._buffer = self._buffer.copy()
        copy._total_bytes = self._total_bytes

        bit_length = (copy._total_bytes * 8) & 0xFFFFFFFFFFFFFFFF
        padding = b"\x80"
        padding += b"\x00" * ((56 - (len(copy._buffer) + 1) % 64) % 64)
        padding += bit_length.to_bytes(8, "big")
        copy._buffer.extend(padding)

        while len(copy._buffer) >= copy.block_size:
            block = bytes(copy._buffer[:copy.block_size])
            del copy._buffer[:copy.block_size]
            copy._process_block(block)

        return b"".join(word.to_bytes(4, "big") for word in copy._state)

    def hexdigest(self) -> str:
        """Return the digest as a lowercase hexadecimal string."""
        return self.digest().hex()

    @classmethod
    def hash(cls, message: bytes) -> str:
        """Convenience method: hash one bytes object and return lowercase hex."""
        return cls().update(message).hexdigest()
