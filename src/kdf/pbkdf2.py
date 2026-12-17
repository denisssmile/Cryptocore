"""PBKDF2-HMAC-SHA256 implementation (RFC 8018 / RFC 2898)."""

try:
    from src.mac.hmac import HMAC
except ModuleNotFoundError:  # direct script execution
    from mac.hmac import HMAC


def _hmac_sha256(key: bytes, message: bytes) -> bytes:
    return HMAC(key).update(message).digest()


def pbkdf2_hmac_sha256(password: bytes | str, salt: bytes, iterations: int = 100_000,
                       dklen: int = 32) -> bytes:
    """Derive exactly ``dklen`` bytes using PBKDF2-HMAC-SHA256.

    Password strings are UTF-8 encoded. Salt must be bytes-like. Iterations
    must be positive; dklen is limited by the PBKDF2 SHA-256 specification.
    """
    if isinstance(password, str):
        password = password.encode("utf-8")
    if not isinstance(password, (bytes, bytearray, memoryview)):
        raise TypeError("password must be str or bytes-like")
    if not isinstance(salt, (bytes, bytearray, memoryview)):
        raise TypeError("salt must be bytes-like")
    if not isinstance(iterations, int) or isinstance(iterations, bool) or iterations < 1:
        raise ValueError("iterations must be a positive integer")
    if not isinstance(dklen, int) or isinstance(dklen, bool) or dklen < 1:
        raise ValueError("dklen must be a positive integer")
    hlen = 32
    if dklen > (2**32 - 1) * hlen:
        raise ValueError("requested key length is too large")
    password, salt = bytes(password), bytes(salt)
    output = bytearray()
    for block_index in range(1, (dklen + hlen - 1) // hlen + 1):
        u = _hmac_sha256(password, salt + block_index.to_bytes(4, "big"))
        accumulator = bytearray(u)
        for _ in range(1, iterations):
            u = _hmac_sha256(password, u)
            for i, value in enumerate(u):
                accumulator[i] ^= value
        output.extend(accumulator)
    return bytes(output[:dklen])
