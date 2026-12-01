"""Generate binary data for the NIST Statistical Test Suite (STS)."""
import argparse
from pathlib import Path

try:
    from src.csprng import generate_random_bytes
except ModuleNotFoundError:  # pragma: no cover
    from csprng import generate_random_bytes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--size-mb", type=int, default=10,
                        help="Размер файла в MiB (по умолчанию: 10)")
    parser.add_argument("--output", default="random_test_data.bin")
    args = parser.parse_args()
    if args.size_mb < 1:
        parser.error("--size-mb должен быть не меньше 1.")

    total_size = args.size_mb * 1024 * 1024
    output = Path(args.output)
    chunk_size = 1024 * 1024
    written = 0
    try:
        with output.open("wb") as stream:
            while written < total_size:
                count = min(chunk_size, total_size - written)
                stream.write(generate_random_bytes(count))
                written += count
    except (OSError, RuntimeError) as exc:
        parser.exit(1, f"Ошибка создания файла: {exc}\n")

    print(f"Создан файл {output} размером {written} байт.")
    print("Передайте этот бинарный файл в NIST STS согласно документации STS.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
