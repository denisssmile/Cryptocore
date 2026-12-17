"""Encrypt-then-MAC using AES-CTR and HMAC-SHA256 with separated keys."""
import hmac
from Crypto.Cipher import AES

try:
    from src.mac.hmac import HMAC
except ModuleNotFoundError:  # pragma: no cover - direct script execution
    from mac.hmac import HMAC

NONCE_SIZE = 16
TAG_SIZE = 32

def derive_keys(master_key: bytes) -> tuple[bytes, bytes]:
    if not isinstance(master_key, (bytes, bytearray)) or len(master_key) < 16:
        raise ValueError("EtM master key must contain at least 16 bytes.")
    enc_key = HMAC(bytes(master_key)).update(b"CryptoCore EtM encryption key").digest()[:16]
    mac_key = HMAC(bytes(master_key)).update(b"CryptoCore EtM authentication key").digest()
    return enc_key, mac_key

def _ctr(data: bytes, key: bytes, nonce: bytes) -> bytes:
    if len(nonce) != NONCE_SIZE:
        raise ValueError("EtM nonce must be exactly 16 bytes.")
    cipher = AES.new(key, AES.MODE_ECB)
    counter = int.from_bytes(nonce, "big")
    out = bytearray()
    for offset in range(0, len(data), 16):
        stream = cipher.encrypt(counter.to_bytes(16, "big"))
        chunk = data[offset:offset + 16]
        out.extend(a ^ b for a, b in zip(chunk, stream))
        counter = (counter + 1) % (1 << 128)
    return bytes(out)

def encrypt(plaintext: bytes, master_key: bytes, aad: bytes = b"",
            nonce: bytes | None = None) -> tuple[bytes, bytes, bytes]:
    try:
        from src.csprng import generate_random_bytes
    except ModuleNotFoundError:  # direct script execution
        from csprng import generate_random_bytes
    enc_key, mac_key = derive_keys(master_key)
    nonce = generate_random_bytes(NONCE_SIZE) if nonce is None else bytes(nonce)
    ciphertext = _ctr(plaintext, enc_key, nonce)
    if len(nonce) != NONCE_SIZE:
        raise ValueError("EtM nonce must be exactly 16 bytes.")
    authenticated = nonce + len(aad).to_bytes(8, "big") + aad + ciphertext
    tag = HMAC(mac_key).update(authenticated).digest()
    return nonce, ciphertext, tag

def decrypt(ciphertext: bytes, tag: bytes, master_key: bytes, nonce: bytes,
            aad: bytes = b"") -> bytes:
    enc_key, mac_key = derive_keys(master_key)
    nonce = bytes(nonce)
    if len(nonce) != NONCE_SIZE:
        raise ValueError("EtM nonce must be exactly 16 bytes.")
    if len(tag) != TAG_SIZE:
        raise ValueError("EtM authentication tag must be exactly 32 bytes.")
    authenticated = nonce + len(aad).to_bytes(8, "big") + aad + ciphertext
    expected = HMAC(mac_key).update(authenticated).digest()
    if not hmac.compare_digest(expected, tag):
        raise ValueError("Authentication failed: AAD mismatch or ciphertext tampered")
    return _ctr(ciphertext, enc_key, nonce)
