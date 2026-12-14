import argparse
import hashlib
import sys
from pathlib import Path

try:
    from src.hash.sha256 import SHA256
except ModuleNotFoundError:  # pragma: no cover - direct script execution
    from hash.sha256 import SHA256


try:  # Supports both `python -m src.main` and `python src/main.py`.
    from src.csprng import generate_random_bytes
except ModuleNotFoundError:  # pragma: no cover - direct script execution
    from csprng import generate_random_bytes

BLOCK_SIZE = 16
MODES = ("ecb", "cbc", "cfb", "ofb", "ctr")


def parse_key(key_hex: str) -> bytes:
    try:
        key = bytes.fromhex(key_hex)
    except ValueError as exc:
        raise ValueError("Ключ должен быть шестнадцатеричной строкой.") from exc
    if len(key) != BLOCK_SIZE:
        raise ValueError("Ключ AES-128 должен содержать 32 HEX-символа (16 байт).")
    return key


def parse_iv(iv_hex: str) -> bytes:
    try:
        iv = bytes.fromhex(iv_hex)
    except ValueError as exc:
        raise ValueError("IV должен быть шестнадцатеричной строкой.") from exc
    if len(iv) != BLOCK_SIZE:
        raise ValueError("IV должен содержать 32 HEX-символа (16 байт).")
    return iv


def add_padding(data: bytes) -> bytes:
    padding_length = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([padding_length]) * padding_length


def remove_padding(data: bytes) -> bytes:
    if not data or len(data) % BLOCK_SIZE:
        raise ValueError("Некорректный размер данных для PKCS#7.")
    padding_length = data[-1]
    if not 1 <= padding_length <= BLOCK_SIZE:
        raise ValueError("Некорректное дополнение PKCS#7.")
    expected = bytes([padding_length]) * padding_length
    if data[-padding_length:] != expected:
        raise ValueError("Проверка дополнения PKCS#7 не пройдена.")
    return data[:-padding_length]


def _aes_ecb(key: bytes):
    from Crypto.Cipher import AES
    return AES.new(key, AES.MODE_ECB)


def encrypt_ecb(data: bytes, key: bytes) -> bytes:
    data = add_padding(data)
    cipher = _aes_ecb(key)
    return b"".join(cipher.encrypt(data[i:i + BLOCK_SIZE])
                    for i in range(0, len(data), BLOCK_SIZE))


def decrypt_ecb(data: bytes, key: bytes) -> bytes:
    if not data or len(data) % BLOCK_SIZE:
        raise ValueError("Зашифрованные данные ECB должны быть кратны 16 байтам.")
    cipher = _aes_ecb(key)
    plain = b"".join(cipher.decrypt(data[i:i + BLOCK_SIZE])
                     for i in range(0, len(data), BLOCK_SIZE))
    return remove_padding(plain)


def encrypt_cbc(data: bytes, key: bytes, iv: bytes) -> bytes:
    cipher = _aes_ecb(key)
    padded = add_padding(data)
    previous = iv
    output = []
    for i in range(0, len(padded), BLOCK_SIZE):
        block = padded[i:i + BLOCK_SIZE]
        mixed = bytes(a ^ b for a, b in zip(block, previous))
        encrypted = cipher.encrypt(mixed)
        output.append(encrypted)
        previous = encrypted
    return b"".join(output)


def decrypt_cbc(data: bytes, key: bytes, iv: bytes) -> bytes:
    if not data or len(data) % BLOCK_SIZE:
        raise ValueError("Зашифрованные данные CBC должны быть кратны 16 байтам.")
    cipher = _aes_ecb(key)
    previous = iv
    output = []
    for i in range(0, len(data), BLOCK_SIZE):
        block = data[i:i + BLOCK_SIZE]
        decrypted = cipher.decrypt(block)
        output.append(bytes(a ^ b for a, b in zip(decrypted, previous)))
        previous = block
    return remove_padding(b"".join(output))


def encrypt_cfb(data: bytes, key: bytes, iv: bytes) -> bytes:
    cipher = _aes_ecb(key)
    feedback = iv
    output = []
    for i in range(0, len(data), BLOCK_SIZE):
        segment = data[i:i + BLOCK_SIZE]
        stream = cipher.encrypt(feedback)
        encrypted = bytes(a ^ b for a, b in zip(segment, stream))
        output.append(encrypted)
        if len(encrypted) == BLOCK_SIZE:
            feedback = encrypted
    return b"".join(output)


def decrypt_cfb(data: bytes, key: bytes, iv: bytes) -> bytes:
    cipher = _aes_ecb(key)
    feedback = iv
    output = []
    for i in range(0, len(data), BLOCK_SIZE):
        segment = data[i:i + BLOCK_SIZE]
        stream = cipher.encrypt(feedback)
        plain = bytes(a ^ b for a, b in zip(segment, stream))
        output.append(plain)
        if len(segment) == BLOCK_SIZE:
            feedback = segment
    return b"".join(output)


def encrypt_ofb(data: bytes, key: bytes, iv: bytes) -> bytes:
    cipher = _aes_ecb(key)
    feedback = iv
    output = []
    for i in range(0, len(data), BLOCK_SIZE):
        feedback = cipher.encrypt(feedback)
        segment = data[i:i + BLOCK_SIZE]
        output.append(bytes(a ^ b for a, b in zip(segment, feedback)))
    return b"".join(output)


def decrypt_ofb(data: bytes, key: bytes, iv: bytes) -> bytes:
    return encrypt_ofb(data, key, iv)


def _crypt_ctr(data: bytes, key: bytes, iv: bytes) -> bytes:
    cipher = _aes_ecb(key)
    counter = int.from_bytes(iv, "big")
    output = []
    for i in range(0, len(data), BLOCK_SIZE):
        stream = cipher.encrypt(counter.to_bytes(BLOCK_SIZE, "big"))
        segment = data[i:i + BLOCK_SIZE]
        output.append(bytes(a ^ b for a, b in zip(segment, stream)))
        counter = (counter + 1) % (1 << 128)
    return b"".join(output)


def encrypt_ctr(data: bytes, key: bytes, iv: bytes) -> bytes:
    return _crypt_ctr(data, key, iv)


def decrypt_ctr(data: bytes, key: bytes, iv: bytes) -> bytes:
    return _crypt_ctr(data, key, iv)


def is_weak_key(key: bytes) -> bool:
    """Detect a few obvious weak/demo keys (not a general strength estimator)."""
    if not key:
        return True
    if len(set(key)) == 1:
        return True
    if key == bytes(range(len(key))) or key == bytes(range(255, 255 - len(key), -1)):
        return True
    return False


def encrypt_data(data: bytes, key: bytes, mode: str, iv: bytes | None = None):
    if mode == "ecb":
        return encrypt_ecb(data, key), None
    if iv is None:
        iv = generate_random_bytes(BLOCK_SIZE)
    if mode == "cbc":
        result = encrypt_cbc(data, key, iv)
    elif mode == "cfb":
        result = encrypt_cfb(data, key, iv)
    elif mode == "ofb":
        result = encrypt_ofb(data, key, iv)
    elif mode == "ctr":
        result = encrypt_ctr(data, key, iv)
    else:
        raise ValueError(f"Неподдерживаемый режим: {mode}")
    return iv + result, iv


def decrypt_data(data: bytes, key: bytes, mode: str, iv: bytes | None = None) -> bytes:
    if mode == "ecb":
        if iv is not None:
            raise ValueError("Параметр --iv не используется в режиме ECB.")
        return decrypt_ecb(data, key)
    if iv is None:
        if len(data) < BLOCK_SIZE:
            raise ValueError("Файл слишком короткий: в нём отсутствует полный IV (16 байт).")
        iv, data = data[:BLOCK_SIZE], data[BLOCK_SIZE:]
    if len(iv) != BLOCK_SIZE:
        raise ValueError("IV должен содержать ровно 16 байт.")
    if mode == "cbc":
        return decrypt_cbc(data, key, iv)
    if mode == "cfb":
        return decrypt_cfb(data, key, iv)
    if mode == "ofb":
        return decrypt_ofb(data, key, iv)
    if mode == "ctr":
        return decrypt_ctr(data, key, iv)
    raise ValueError(f"Неподдерживаемый режим: {mode}")


def build_encryption_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptocore",
        description="Шифрование файлов AES-128 (ECB, CBC, CFB, OFB, CTR).",
    )
    parser.add_argument("--algorithm", required=True, choices=["aes"])
    parser.add_argument("--mode", required=True, choices=MODES)
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--encrypt", action="store_true")
    operation.add_argument("--decrypt", action="store_true")
    parser.add_argument("--key", help="Ключ AES-128 в HEX (при шифровании можно не указывать)")
    parser.add_argument("--iv", help="IV в HEX (только для расшифровки режимов CBC/CFB/OFB/CTR)")
    parser.add_argument("--input", required=True)
    parser.add_argument("--output")
    return parser


def encryption_main(argv=None) -> int:
    parser = build_encryption_parser()
    args = parser.parse_args(argv)
    args = parser.parse_args()
    try:
        if args.decrypt and args.key is None:
            parser.error("для расшифрования параметр --key обязателен.")
        if args.encrypt and args.iv is not None:
            raise ValueError("--iv нельзя указывать при шифровании: IV генерируется автоматически.")
        if args.mode == "ecb" and args.iv is not None:
            raise ValueError("--iv не применяется в режиме ECB.")
        iv = parse_iv(args.iv) if args.iv is not None else None

        input_path = Path(args.input)
        if not input_path.is_file():
            raise ValueError(f"Входной файл не найден: {input_path}")
        output_path = Path(args.output) if args.output else (
            Path(str(input_path) + ".enc") if args.encrypt else Path(str(input_path) + ".dec")
        )
        if input_path.resolve() == output_path.resolve():
            raise ValueError("Входной и выходной файлы должны отличаться.")

        if args.key is None:
            key = generate_random_bytes(BLOCK_SIZE)
            print(f"[INFO] Generated random key: {key.hex()}", flush=True)
        else:
            key = parse_key(args.key)
            if is_weak_key(key):
                print(
                    "[WARNING] Переданный ключ выглядит слабым "
                    "(например, состоит из одинаковых или последовательных байтов).",
                    file=sys.stderr,
                )

        data = input_path.read_bytes()
        result = (encrypt_data(data, key, args.mode)[0] if args.encrypt
                  else decrypt_data(data, key, args.mode, iv))
        output_path.write_bytes(result)
        action = "Зашифровано" if args.encrypt else "Расшифровано"
        print(f"{action} ({args.mode.upper()}): {input_path} -> {output_path}")
        return 0
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1


HASH_ALGORITHMS = ("sha256", "sha3-256")


def hmac_file(input_path: str, key_hex: str, algorithm: str = "sha256") -> str:
    """Compute HMAC-SHA256 from scratch while reading the file in chunks."""
    try:
        from src.mac.hmac import HMAC
    except ModuleNotFoundError:  # pragma: no cover - direct script execution
        from mac.hmac import HMAC

    if algorithm != "sha256":
        raise ValueError("HMAC поддерживает только алгоритм sha256.")
    try:
        key = bytes.fromhex(key_hex)
    except ValueError as exc:
        raise ValueError("--key должен быть HEX-строкой.") from exc
    if not key:
        raise ValueError("--key не должен быть пустым.")

    mac = HMAC(key)
    if input_path == "-":
        stream = sys.stdin.buffer
        while True:
            chunk = stream.read(8192)
            if not chunk:
                break
            mac.update(chunk)
    else:
        with open(input_path, "rb") as stream:
            while True:
                chunk = stream.read(8192)
                if not chunk:
                    break
                mac.update(chunk)
    return mac.hexdigest()



def hash_file(input_path: str, algorithm: str) -> str:
    """Hash a file in fixed-size chunks without loading it all into memory."""
    if algorithm not in HASH_ALGORITHMS:
        raise ValueError(f"Неподдерживаемый алгоритм хеширования: {algorithm}")
    hasher = SHA256() if algorithm == "sha256" else hashlib.sha3_256()
    if input_path == "-":
        import sys
        stream = sys.stdin.buffer
        while True:
            chunk = stream.read(8192)
            if not chunk:
                break
            hasher.update(chunk)
    else:
        with open(input_path, "rb") as stream:
            while True:
                chunk = stream.read(8192)
                if not chunk:
                    break
                hasher.update(chunk)
    return hasher.hexdigest()


def build_dgst_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptocore dgst",
        description="Вычисление криптографического хеша файла.",
    )
    parser.add_argument("--algorithm", required=True, choices=HASH_ALGORITHMS)
    parser.add_argument("--input", required=True, help="Путь к файлу или - для stdin")
    parser.add_argument("--output", help="Файл для записи результата (необязательно)")
    parser.add_argument("--hmac", action="store_true", help="Вычислить HMAC вместо обычного хеша")
    parser.add_argument("--key", help="Ключ HMAC в HEX (обязателен с --hmac)")
    parser.add_argument("--verify", help="Файл с ожидаемым HMAC для проверки")
    return parser


def dgst_main(argv=None) -> int:
    parser = build_dgst_parser()
    args = parser.parse_args(argv)
    try:
        if args.input != "-" and not Path(args.input).is_file():
            raise ValueError(f"Входной файл не найден: {args.input}")
        if args.hmac:
            if not args.key:
                raise ValueError("При использовании --hmac параметр --key обязателен.")
            digest = hmac_file(args.input, args.key, args.algorithm)
        else:
            if args.key:
                raise ValueError("Параметр --key можно использовать только вместе с --hmac.")
            if args.verify:
                raise ValueError("Параметр --verify можно использовать только вместе с --hmac.")
            digest = hash_file(args.input, args.algorithm)

        output_line = f"{digest} {args.input}\n"
        if args.output:
            output_path = Path(args.output)
            if args.input != "-" and Path(args.input).resolve() == output_path.resolve():
                raise ValueError("Входной и выходной файлы должны отличаться.")
            output_path.write_text(output_line, encoding="utf-8")

        if args.verify:
            expected_text = Path(args.verify).read_text(encoding="utf-8").strip()
            expected = expected_text.split()[0] if expected_text else ""
            import hmac as secure_compare
            if not secure_compare.compare_digest(digest.lower(), expected.lower()):
                print("[ERROR] HMAC verification failed", file=sys.stderr)
                return 1
            print("[OK] HMAC verification successful")
            return 0

        if not args.output:
            print(output_line, end="")
        return 0
    except (ValueError, OSError, RuntimeError, IndexError) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1


def main() -> int:
    # Preserve the Sprint 1-3 encryption CLI; route the new subcommand separately.
    argv = sys.argv[1:]
    if argv and argv[0] == "dgst":
        return dgst_main(argv[1:])
    return encryption_main(argv)


if __name__ == "__main__":
    sys.exit(main())
