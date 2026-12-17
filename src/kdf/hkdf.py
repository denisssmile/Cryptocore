"""Deterministic context-separated key hierarchy helper."""
try:
    from src.mac.hmac import HMAC
except ModuleNotFoundError:  # direct script execution
    from mac.hmac import HMAC


def derive_key(master_key: bytes, context: str, length: int = 32) -> bytes:
    """Derive ``length`` bytes using HMAC-SHA256(context || counter).

    This is the project's Sprint 7 context KDF (not RFC 5869 HKDF).
    Use a distinct, stable context label for each key purpose.
    """
    if not isinstance(master_key, (bytes, bytearray, memoryview)) or not master_key:
        raise ValueError("master_key must be non-empty bytes-like data")
    if not isinstance(context, str) or not context:
        raise ValueError("context must be a non-empty string")
    if not isinstance(length, int) or isinstance(length, bool) or length < 1:
        raise ValueError("length must be a positive integer")
    if length > (2**32 - 1) * 32:
        raise ValueError("requested key length is too large")
    context_bytes = context.encode("utf-8")
    result = bytearray()
    for counter in range(1, (length + 31) // 32 + 1):
        result.extend(HMAC(bytes(master_key)).update(context_bytes + counter.to_bytes(4, "big")).digest())
    return bytes(result[:length])
