# CryptoCore — API и техническая документация

**Версия:** 1.0.0  
**Язык:** Python 3.10+  
**Назначение:** учебный проект по симметричной криптографии, хешированию, аутентификации и получению ключей.

> **Важно:** CryptoCore предназначен для обучения и демонстрации. Это не сертифицированное и не проверенное промышленное средство защиты информации. Не используйте его для хранения критичных секретов.

## 1. Архитектура

```text
Пользователь / CLI
       |
       v
  src/main.py  — аргументы, проверка ввода, чтение/запись файлов
       |
       +--> src/modes/classic.py — AES ECB/CBC/CFB/OFB/CTR
       |          |
       |          +--> PyCryptodome — базовая операция AES
       |
       +--> src/modes/gcm.py — AES-GCM, GHASH, поле GF(2^128)
       |
       +--> src/aead/etm.py — Encrypt-then-MAC
       |          |
       |          +--> src/mac/hmac.py
       |
       +--> src/hash/sha256.py — SHA-256
       +--> hashlib.sha3_256 — SHA3-256
       +--> src/mac/hmac.py — HMAC-SHA256
       +--> src/kdf/pbkdf2.py — PBKDF2-HMAC-SHA256
       +--> src/kdf/hkdf.py — контекстное расширение ключа
       +--> src/csprng.py — os.urandom
```

## 2. Зависимости и совместимость

- Python 3.10 или новее.
- `pycryptodome==3.24.1` — AES-примитив.
- `pytest` — необязательная зависимость для запуска тестов через pytest.
- OpenSSL — внешняя программа для отдельных проверок совместимости, если она установлена.

Установка: `python -m pip install -e .`  
Консольная команда: `cryptocore`. Альтернативный запуск: `python -m src.main`.

## 3. Модули и публичные функции

### 3.1 `src.modes.classic` — классические режимы AES

Все функции работают с `bytes`. Ключ AES-128 — ровно 16 байт. IV для CBC/CFB/OFB/CTR — 16 байт.

| Функция | Сигнатура | Назначение |
|---|---|---|
| `encrypt_ecb` | `(data: bytes, key: bytes) -> bytes` | Шифрование ECB с PKCS#7 |
| `decrypt_ecb` | `(data: bytes, key: bytes) -> bytes` | Расшифрование ECB и удаление PKCS#7 |
| `encrypt_cbc` | `(data: bytes, key: bytes, iv: bytes) -> bytes` | Шифрование CBC с PKCS#7 |
| `decrypt_cbc` | `(data: bytes, key: bytes, iv: bytes) -> bytes` | Расшифрование CBC |
| `encrypt_cfb` / `decrypt_cfb` | `(data: bytes, key: bytes, iv: bytes) -> bytes` | CFB-128 без дополнения |
| `encrypt_ofb` / `decrypt_ofb` | `(data: bytes, key: bytes, iv: bytes) -> bytes` | OFB без дополнения |
| `encrypt_ctr` / `decrypt_ctr` | `(data: bytes, key: bytes, iv: bytes) -> bytes` | CTR без дополнения |
| `add_padding` | `(data: bytes) -> bytes` | Добавляет PKCS#7 |
| `remove_padding` | `(data: bytes) -> bytes` | Проверяет и удаляет PKCS#7 |

**Ошибки:** `ValueError` при неверной длине IV/блока или некорректном padding; ошибки AES могут поступать от PyCryptodome.

**Безопасность:** ECB раскрывает одинаковые блоки открытого текста. CBC/CFB/OFB/CTR не обеспечивают аутентификацию и сами по себе не обнаруживают подмену. В CLI случайный IV добавляется в начало файла для CBC/CFB/OFB/CTR.

### 3.2 `src.modes.gcm` — AES-GCM

- `encrypt(plaintext: bytes, key: bytes, nonce: bytes | None = None, aad: bytes = b"") -> tuple[bytes, bytes, bytes]`  
  Возвращает `(nonce, ciphertext, tag)`. При отсутствии nonce создаёт случайный nonce длиной 12 байт. Tag — 16 байт.
- `decrypt(ciphertext: bytes, tag: bytes, key: bytes, nonce: bytes, aad: bytes = b"") -> bytes`  
  Проверяет тег аутентификации до возврата открытого текста. При ошибке проверки возникает `ValueError`.
- `gf128_multiply(x: int, y: int) -> int` — умножение элементов поля GF(2^128).
- `ghash(h: bytes, data: bytes) -> bytes` — вычисление GHASH.

Формат файла CLI: `nonce (12 байт) || ciphertext || tag (16 байт)`. AAD — дополнительные аутентифицируемые данные: они не шифруются, но входят в проверку тега.

**Критически важно:** никогда не повторяйте nonce с тем же ключом. При изменении ciphertext, tag или AAD расшифрование должно завершиться ошибкой.

### 3.3 `src.aead.etm` — Encrypt-then-MAC

- `derive_keys(master_key: bytes) -> tuple[bytes, bytes]` — получает отдельные ключи шифрования AES-128 и аутентификации HMAC-SHA256.
- `encrypt(plaintext: bytes, master_key: bytes, aad: bytes = b"", nonce: bytes | None = None) -> tuple[bytes, bytes, bytes]` — возвращает `(nonce, ciphertext, tag)`.
- `decrypt(ciphertext: bytes, tag: bytes, master_key: bytes, nonce: bytes, aad: bytes = b"") -> bytes` — проверяет MAC до расшифрования; при ошибке вызывает `ValueError`.

Тег охватывает nonce, длину AAD, AAD и ciphertext. Формат CLI-файла: `nonce (16 байт) || ciphertext || HMAC-SHA256 tag (32 байта)`.

### 3.4 `src.hash.sha256` — SHA-256

Класс `SHA256` реализует SHA-256 в коде проекта.

- `SHA256()` — создаёт новый объект хеширования.
- `update(data: bytes) -> None` — добавляет очередную порцию данных.
- `digest() -> bytes` — возвращает 32 байта результата.
- `hexdigest() -> str` — возвращает 64 символа HEX.

Пример:

```python
from src.hash.sha256 import SHA256

h = SHA256()
h.update(b"hello")
print(h.hexdigest())
```

### 3.5 SHA3-256

В CLI SHA3-256 вызывается через стандартный модуль Python `hashlib`:

```python
import hashlib
digest_hex = hashlib.sha3_256(b"hello").hexdigest()
```

То есть SHA3-256 не реализован вручную в исходниках CryptoCore.

### 3.6 `src.mac.hmac` — HMAC-SHA256

Класс `HMAC`:

- `HMAC(key: bytes)` — создаёт объект HMAC с ключом произвольной длины.
- `update(data: bytes) -> None` — добавляет данные.
- `digest() -> bytes` — возвращает 32-байтовый тег.
- `hexdigest() -> str` — возвращает тег в HEX.
- `compute(data: bytes) -> str` — вычисляет HMAC для одного блока данных.

Внутри используется формула:

`HMAC(K, m) = SHA256((K xor opad) || SHA256((K xor ipad) || m))`.

Ключи длиннее 64 байт предварительно хешируются, короткие дополняются нулевыми байтами до 64 байт.

### 3.7 `src.kdf.pbkdf2` — PBKDF2-HMAC-SHA256

`pbkdf2_hmac_sha256(password: bytes | str, salt: bytes, iterations: int = 100000, dklen: int = 32) -> bytes`

Назначение — получить криптографический ключ из пароля. Пароль-строка кодируется UTF-8. Соль должна быть байтовой последовательностью. Число итераций и длина результата должны быть допустимыми положительными значениями.

PBKDF2 многократно применяет HMAC, повышая стоимость перебора пароля. Соль не является секретом; она должна быть случайной и уникальной для каждого нового вывода ключа.

### 3.8 `src.kdf.hkdf` — контекстное расширение ключа

`derive_key(master_key: bytes, context: str, length: int = 32) -> bytes`

Создаёт производный ключ с помощью блоков `HMAC(master_key, context || counter)`. Разные context, например `encryption` и `authentication`, позволяют получать разные ключи из одного мастер-ключа.

**Терминологическое уточнение:** эта функция реализует проектную схему контекстного расширения из задания. Это не стандартный HKDF по RFC 5869.

### 3.9 `src.csprng` — криптографическая случайность

`generate_random_bytes(num_bytes: int) -> bytes`

Получает случайные байты через `os.urandom`. Используется для автоматической генерации ключа и IV/nonce. При некорректной длине возможен `ValueError`, при системной ошибке — `RuntimeError`.

## 4. CLI: команды и параметры

### Шифрование/расшифрование

```text
cryptocore --algorithm aes --mode MODE (--encrypt | --decrypt)
           [--key HEX] [--iv HEX] [--aad HEX]
           --input FILE [--output FILE]
```

Режимы: `ecb`, `cbc`, `cfb`, `ofb`, `ctr`, `gcm`, `etm`.

- `--key`: 16-байтовый ключ AES-128 в HEX. При шифровании можно не указывать — ключ будет создан автоматически и выведен в терминал. При расшифровании ключ обязателен.
- `--iv` / `--nonce`: IV/nonce для расшифрования в случаях, когда он хранится отдельно. При обычном использовании он читается из начала файла.
- `--aad`: AAD в HEX; применяется только к GCM и EtM.
- `--output`: если не задан, создаётся имя с суффиксом `.enc` или `.dec`.

### Хеширование и HMAC

```text
cryptocore dgst --algorithm (sha256 | sha3-256) --input FILE
                [--output FILE] [--hmac --key HEX] [--verify FILE]
```

`--verify` предназначен для проверки HMAC и используется совместно с `--hmac`.

### Получение ключа из пароля

```text
cryptocore derive --password TEXT [--salt HEX]
                  [--iterations N] [--length BYTES]
                  [--algorithm pbkdf2] [--output FILE]
```

По умолчанию: 100 000 итераций, длина результата 32 байта. При отсутствии соли создаётся случайная 16-байтовая соль. В stdout выводятся `KEY_HEX SALT_HEX`. Если задан `--output`, туда записываются сырые байты ключа.

## 5. Пример использования API

```python
from src.kdf.pbkdf2 import pbkdf2_hmac_sha256
from src.kdf.hkdf import derive_key

master = pbkdf2_hmac_sha256("example password", b"random salt", 100_000, 32)
encryption_key = derive_key(master, "encryption", 16)
authentication_key = derive_key(master, "authentication", 32)
```

## 6. Ограничения

1. CLI шифрования читает входной файл целиком через `read_bytes()`. Для очень больших файлов расход памяти сопоставим с размером входного файла.
2. Хеширование и HMAC, напротив, читают файл порциями по 8192 байта.
3. Наличие реализации не доказывает соответствие всем официальным тест-векторам. Результаты тестов и внешней совместимости следует смотреть в `COMPLIANCE.md`.
4. Для классических режимов, GCM и EtM нельзя заявлять промышленную стойкость без независимого аудита и полного набора проверок.
