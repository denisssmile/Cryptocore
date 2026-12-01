"""Cryptographically secure random byte generation for CryptoCore."""
import os


def generate_random_bytes(num_bytes: int) -> bytes:
    """Return *num_bytes* bytes from the operating system CSPRNG.

    Raises:
        ValueError: if num_bytes is not a non-negative integer.
        RuntimeError: if the operating system random source fails.
    """
    if isinstance(num_bytes, bool) or not isinstance(num_bytes, int) or num_bytes < 0:
        raise ValueError("num_bytes должен быть неотрицательным целым числом.")
    try:
        return os.urandom(num_bytes)
    except (OSError, NotImplementedError) as exc:
        raise RuntimeError(
            "Не удалось получить криптографически стойкие случайные данные "
            "от операционной системы. Проверьте системный генератор случайных чисел."
        ) from exc
