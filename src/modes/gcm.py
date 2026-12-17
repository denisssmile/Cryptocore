"""Educational AES-GCM implementation following NIST SP 800-38D."""
import hmac
from Crypto.Cipher import AES

BLOCK_SIZE = 16
TAG_SIZE = 16
DEFAULT_NONCE_SIZE = 12
R = 0xE1000000000000000000000000000000
MASK128 = (1 << 128) - 1

def _aes_block(key: bytes, block: bytes) -> bytes:
    if len(block) != 16:
        raise ValueError("AES block must be exactly 16 bytes.")
    return AES.new(key, AES.MODE_ECB).encrypt(block)

def gf128_multiply(x: int, y: int) -> int:
    """Multiply two GF(2^128) elements using the GCM reduction polynomial."""
    z = 0
    v = y
    for bit in range(128):
        if (x >> (127 - bit)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ R
        else:
            v >>= 1
    return z & MASK128

def _blocks(data: bytes):
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        yield chunk.ljust(16, b"\x00")

def ghash(h: bytes, data: bytes) -> bytes:
    if len(h) != 16:
        raise ValueError("GHASH key H must be 16 bytes.")
    h_int = int.from_bytes(h, "big")
    y = 0
    for block in _blocks(data):
        y = gf128_multiply(y ^ int.from_bytes(block, "big"), h_int)
    return y.to_bytes(16, "big")

def _ghash_aad_ciphertext(h: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    h_int = int.from_bytes(h, "big")
    y = 0
    for section in (aad, ciphertext):
        for block in _blocks(section):
            y = gf128_multiply(y ^ int.from_bytes(block, "big"), h_int)
    lengths = (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    y = gf128_multiply(y ^ int.from_bytes(lengths, "big"), h_int)
    return y.to_bytes(16, "big")

def _inc32(block: bytes) -> bytes:
    value = (int.from_bytes(block[12:], "big") + 1) & 0xFFFFFFFF
    return block[:12] + value.to_bytes(4, "big")

def _j0(h: bytes, nonce: bytes) -> bytes:
    if not nonce:
        raise ValueError("GCM nonce must not be empty.")
    if len(nonce) == 12:
        return nonce + b"\x00\x00\x00\x01"
    padded = nonce + b"\x00" * ((16 - len(nonce) % 16) % 16)
    padded += b"\x00" * 8 + (len(nonce) * 8).to_bytes(8, "big")
    return ghash(h, padded)

def _ctr_crypt(data: bytes, key: bytes, initial_counter: bytes) -> bytes:
    counter = initial_counter
    output = bytearray()
    for offset in range(0, len(data), 16):
        counter = _inc32(counter)
        stream = _aes_block(key, counter)
        chunk = data[offset:offset + 16]
        output.extend(a ^ b for a, b in zip(chunk, stream))
    return bytes(output)

def encrypt(plaintext: bytes, key: bytes, nonce: bytes | None = None,
            aad: bytes = b"") -> tuple[bytes, bytes, bytes]:
    """Return (nonce, ciphertext, 16-byte tag)."""
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes.")
    if nonce is None:
        try:
            from src.csprng import generate_random_bytes
        except ModuleNotFoundError:  # pragma: no cover
            from csprng import generate_random_bytes
        nonce = generate_random_bytes(DEFAULT_NONCE_SIZE)
    h = _aes_block(key, b"\x00" * 16)
    j0 = _j0(h, nonce)
    ciphertext = _ctr_crypt(plaintext, key, j0)
    auth = _ghash_aad_ciphertext(h, aad, ciphertext)
    tag = bytes(a ^ b for a, b in zip(_aes_block(key, j0), auth))
    return nonce, ciphertext, tag

def decrypt(ciphertext: bytes, tag: bytes, key: bytes, nonce: bytes,
            aad: bytes = b"") -> bytes:
    """Authenticate before decrypting; raises ValueError on any tag mismatch."""
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes.")
    if len(tag) != TAG_SIZE:
        raise ValueError("GCM tag must be exactly 16 bytes.")
    h = _aes_block(key, b"\x00" * 16)
    j0 = _j0(h, nonce)
    auth = _ghash_aad_ciphertext(h, aad, ciphertext)
    expected = bytes(a ^ b for a, b in zip(_aes_block(key, j0), auth))
    if not hmac.compare_digest(expected, tag):
        raise ValueError("Authentication failed: AAD mismatch or ciphertext tampered")
    return _ctr_crypt(ciphertext, key, j0)
