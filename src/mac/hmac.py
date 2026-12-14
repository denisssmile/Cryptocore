"""Educational HMAC-SHA256 implementation based on CryptoCore SHA256."""
try:
    from src.hash.sha256 import SHA256
except ModuleNotFoundError:  # pragma: no cover - direct script execution
    from hash.sha256 import SHA256


class HMAC:
    block_size = 64
    digest_size = 32

    def __init__(self, key: bytes):
        if not isinstance(key, (bytes, bytearray, memoryview)):
            raise TypeError("HMAC key must be bytes-like")
        key = bytes(key)
        self._original_key = key
        if len(key) > self.block_size:
            key = SHA256().update(key).digest()
        key = key.ljust(self.block_size, bytes([0]))
        self._ipad = bytes(byte ^ 0x36 for byte in key)
        self._opad = bytes(byte ^ 0x5C for byte in key)
        self._inner = SHA256().update(self._ipad)

    def update(self, message: bytes):
        self._inner.update(message)
        return self

    def digest(self) -> bytes:
        inner_digest = self._inner.digest()
        return SHA256().update(self._opad + inner_digest).digest()

    def hexdigest(self) -> str:
        return self.digest().hex()

    def compute(self, message: bytes) -> str:
        """One-shot helper, preserving the expected simple API."""
        return HMAC(self._original_key).update(message).hexdigest()
