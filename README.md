# CryptoCore


> Полная документация:
> - [Руководство пользователя](docs/USERGUIDE.md)
> - [API и техническое описание](docs/API.md)
> - [Руководство разработчика](docs/DEVELOPMENT.md)
> - [Памятка к защите курсовой](docs/DEFENSE_GUIDE.md)
> - [Фактический статус соответствия требованиям](docs/COMPLIANCE.md)


CryptoCore — консольная программа для шифрования и расшифрования файлов с помощью AES-128.

## Возможности

- AES-128, режимы ECB, CBC, CFB, OFB и CTR.
- Для ECB и CBC применяется дополнение PKCS#7.
- CFB, OFB и CTR обрабатывают неполные последние блоки без дополнения.
- Для ключей и IV используется отдельный модуль `src/csprng.py`.
- CSPRNG получает случайные байты через `os.urandom()` — системный криптографически стойкий источник случайности.
- Для CBC/CFB/OFB/CTR IV записывается в первые 16 байт выходного файла.
- При расшифровании IV автоматически читается из файла или может быть передан через `--iv`.

## Требования

- Python 3.10+
- pycryptodome

## Установка

Рекомендуется Python 3.10 или новее. Из корневой папки проекта выполните:

```bash
python -m venv .venv
# Windows PowerShell:
.venv\\Scripts\\Activate.ps1
# macOS/Linux:
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

После установки должна быть доступна команда `cryptocore`. Если установка консольной команды не требуется, можно запускать `python -m src.main`.

## Запуск

### Автоматическая генерация ключа

При шифровании параметр `--key` можно не указывать. CryptoCore создаст случайный 16-байтовый ключ AES-128, выведет его в терминал в HEX и продолжит шифрование.

```bash
cryptocore --algorithm aes --mode ctr --encrypt --input plaintext.txt --output ciphertext.bin
```

Пример строки в терминале:

```text
[INFO] Generated random key: 1a2b3c4d5e6f7890fedcba9876543210
```

**Сохраните этот ключ.** Он не записывается в файл шифротекста и необходим для последующего расшифрования.

### Шифрование с пользовательским ключом

Если `--key` указан, программа использует именно его:

```bash
cryptocore --algorithm aes --mode cbc --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output ciphertext.bin
```

### Расшифрование

При расшифровании `--key` обязателен. Для файла, зашифрованного с автоматически созданным ключом, укажите ключ, который программа вывела при шифровании:

```bash
cryptocore --algorithm aes --mode ctr --decrypt --key 1a2b3c4d5e6f7890fedcba9876543210 --input ciphertext.bin --output decrypted.txt
```

Если `--key` не указан при расшифровании, программа завершится с ошибкой.

### ECB

```bash
cryptocore --algorithm aes --mode ecb --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output ciphertext.bin
cryptocore --algorithm aes --mode ecb --decrypt --key 000102030405060708090a0b0c0d0e0f --input ciphertext.bin --output decrypted.txt
```

### IV для CBC, CFB, OFB и CTR

При шифровании IV создаётся автоматически с помощью CSPRNG и добавляется в начало выходного файла. При расшифровании он читается из первых 16 байт файла. Если шифротекст не содержит IV (например, создан OpenSSL), его можно передать явно:

```bash
cryptocore --algorithm aes --mode cbc --decrypt --key 000102030405060708090a0b0c0d0e0f --iv AABBCCDDEEFF00112233445566778899 --input ciphertext_without_iv.bin --output decrypted.txt
```

Для CFB, OFB и CTR замени `cbc` на нужное имя режима.

### Предупреждение о слабом ключе

Для некоторых очевидно слабых ключей (например, состоящих из одинаковых или последовательных байтов) программа выводит предупреждение в stderr. Это простая эвристика, а не полноценная оценка стойкости ключа.

## Тестирование

Запуск всех автоматических тестов:

```bash
python -m unittest discover -s tests -v
```

Тесты проверяют:
- сохранение функциональности режимов AES;
- генерацию случайных данных заданной длины и обработку ошибки системного источника;
- отсутствие повторов среди 1000 сгенерированных 16-байтовых ключей;
- базовую долю единичных битов в большой выборке;
- шифрование без `--key` и последующее расшифрование с выведенным ключом;
- обязательность `--key` при расшифровании.

Проверка распределения битов является только базовой проверкой и не заменяет NIST STS.

## Подготовка данных для NIST Statistical Test Suite

Создать бинарный файл размером 10 MiB:

```bash
python scripts/generate_nist_data.py
```

Можно задать другой размер в MiB и имя файла:

```bash
python scripts/generate_nist_data.py --size-mb 50 --output nist_sample.bin
```

Далее:

1. Скачайте NIST Statistical Test Suite (STS) с официальной страницы NIST и следуйте инструкции, приложенной к выбранной версии STS.
2. Скомпилируйте STS в соответствии с его документацией.
3. Запустите программу `assess`, задав длину последовательности в битах согласно размеру и формату входных данных, которые требует ваша версия STS. Для примера из задания команда имеет вид `./assess 1000000`.
4. В интерактивном меню укажите подготовленный файл и выполните предусмотренные набором тесты.
5. Сохраните отчёты STS и внесите фактические результаты (число успешно пройденных тестов и p-value) в отчёт по проекту.

Критерий из задания: большинство тестов должно пройти с p-value ≥ 0.01; небольшое число статистических отклонений возможно. Не следует указывать, что NIST STS пройден, пока тестирование действительно не выполнено и результаты не сохранены.

**Важно:** скрипт создаёт бинарные данные с помощью `generate_random_bytes`. Сам запуск NIST STS выполняется отдельно, в установленной среде NIST STS.

## Совместимость с OpenSSL

Для проверки совместимости используй одинаковые ключ, IV и входные данные. При проверке CryptoCore-to-OpenSSL извлеки первые 16 байт (IV) из файла CryptoCore. Для OpenSSL-to-CryptoCore передавай IV через `--iv`, поскольку OpenSSL обычно сохраняет только шифротекст.

Пример команд OpenSSL для CBC:

```bash
openssl enc -aes-128-cbc -d -K 000102030405060708090A0B0C0D0E0F -iv AABBCCDDEEFF00112233445566778899 -in ciphertext_without_iv.bin -out openssl_decrypted.txt
openssl enc -aes-128-cbc -K 000102030405060708090A0B0C0D0E0F -iv AABBCCDDEEFF00112233445566778899 -in plaintext.txt -out openssl_ciphertext.bin
```

Для CFB, OFB и CTR замени название режима на `-aes-128-cfb`, `-aes-128-ofb` или `-aes-128-ctr` (если сборка OpenSSL поддерживает соответствующий cipher).

## Примечание по безопасности

ECB не рекомендуется для защиты реальных данных. Учебная реализация предназначена для демонстрации AES-128 и управления ключом/IV в рамках задания.


## Sprint 4: вычисление хешей (dgst)

CryptoCore поддерживает отдельную подкоманду `dgst` для проверки целостности файлов.

### Поддерживаемые алгоритмы

- `sha256` — SHA-256 по NIST FIPS 180-4, реализован самостоятельно в `src/hash/sha256.py`. Реализация использует блоки по 64 байта, стандартное дополнение сообщения и 64 раунда преобразований.
- `sha3-256` — SHA3-256 (Keccak sponge construction, NIST FIPS 202), через проверенную стандартную библиотеку Python `hashlib`.

Оба алгоритма возвращают 256-битный дайджест в виде 64 символов шестнадцатеричного числа в нижнем регистре. Хеш не является шифрованием и не требует ключа.

### Вычисление хеша файла

```bash
cryptocore dgst --algorithm sha256 --input document.pdf
cryptocore dgst --algorithm sha3-256 --input backup.tar
```

Формат вывода соответствует `sum`-утилитам:

```text
HASH_VALUE INPUT_FILE_PATH
```

Сохранение результата в файл:

```bash
cryptocore dgst --algorithm sha3-256 --input backup.tar --output backup.sha3
```

В `--output` записывается та же строка, которая была бы напечатана в stdout.

В качестве входа также можно указать `-` для чтения бинарных данных из stdin:

```bash
echo -n "abc" | cryptocore dgst --algorithm sha256 --input -
```

### Обработка больших файлов

Файл читается в бинарном режиме блоками по 8192 байта. Вся входная информация не загружается в память целиком; потребление памяти зависит от размера буфера, а не от размера файла.

Проверка файла больше 1 GiB в PowerShell:

```powershell
fsutil file createnew large_test.bin 1073741825
cryptocore dgst --algorithm sha256 --input large_test.bin
Get-FileHash large_test.bin -Algorithm SHA256
cryptocore dgst --algorithm sha3-256 --input large_test.bin
```

Для независимого сравнения SHA3-256 в среде с установленной утилитой `sha3sum`:

```bash
sha3sum -a 256 backup.tar
```

### Тесты Sprint 4

Запуск всего набора:

```bash
python -m unittest discover -s tests -v
```

Тесты хеширования проверяют:
- NIST known-answer vectors SHA-256 для пустого сообщения, `abc` и длинного сообщения;
- сравнение с `hashlib.sha256` на сообщениях разных длин;
- потоковые вызовы `update()` маленькими кусками;
- SHA3-256 и файловое хеширование;
- CLI формат вывода, запись в `--output` и ошибку отсутствующего файла;
- лавинный эффект при изменении одного символа.

**Ограничение:** SHA-256 реализован на Python для учебного проекта и существенно медленнее оптимизированных системных библиотек. Для производственного использования следует применять проверенную криптографическую библиотеку.


## Sprint 5: HMAC-SHA256 (контроль целостности и подлинности)

HMAC — код аутентификации сообщения, который использует секретный ключ и криптографический хеш. В отличие от обычного SHA-256, HMAC позволяет проверять, что файл не был изменён и создан/подготовлен обладателем ключа. Реализация находится в `src/mac/hmac.py` и использует собственную SHA-256 из Sprint 4 по RFC 2104.

### Вычисление HMAC

```bash
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input message.txt
```

Формат вывода: `HMAC_VALUE INPUT_FILE_PATH`. Ключ задаётся шестнадцатеричной строкой и может иметь произвольную длину.

### Проверка сохранённого HMAC

```bash
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input message.txt --verify expected_hmac.txt
```

При совпадении программа выводит `[OK] HMAC verification successful` и возвращает код 0. При несовпадении выводит ошибку и возвращает ненулевой код. Файл проверки может содержать только HMAC или стандартную строку `HMAC_VALUE FILENAME`.

HMAC читает входные данные блоками по 8192 байта, поэтому не загружает весь файл в память. Внутри применяется формула `H((K xor opad) || H((K xor ipad) || message))`; ключи длиннее 64 байт предварительно хешируются, а короткие дополняются нулями до размера блока.

### Тесты Sprint 5

```bash
python -m unittest discover -s tests -v
```

Тесты включают векторы RFC 4231, короткие/равные/длинные ключи, пустое сообщение и потоковое обновление HMAC.


## Sprint 6: аутентифицированное шифрование (AEAD)

CryptoCore добавляет два режима, объединяющих конфиденциальность и проверку целостности:
- **GCM (AES-GCM)** — реализация GHASH и умножения в GF(2^128) по NIST SP 800-38D. Используется AES-128 из установленной зависимости PyCryptodome.
- **EtM (Encrypt-then-MAC)** — AES-CTR для шифрования и HMAC-SHA256 для аутентификации. Ключи шифрования и MAC раздельно выводятся из мастер-ключа с разными контекстными метками.

### AES-GCM

Формат файла: `nonce (12 байт) || ciphertext || tag (16 байт)`. Nonce создаётся случайно при шифровании. Для расшифрования он автоматически читается из начала файла. Параметр `--aad` задаёт дополнительные аутентифицируемые данные в HEX; AAD не шифруются, но входят в проверку тега.

```bash
cryptocore --algorithm aes --mode gcm --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output ciphertext.bin --aad aabbccddeeff
cryptocore --algorithm aes --mode gcm --decrypt --key 000102030405060708090a0b0c0d0e0f --input ciphertext.bin --output decrypted.txt --aad aabbccddeeff
```

Для файла, где nonce хранится отдельно, его можно передать при расшифровании через `--nonce` (или совместимый алиас `--iv`); в этом случае входной файл содержит только ciphertext и tag. Изменение AAD, ciphertext или tag приводит к ошибке аутентификации. До успешной проверки тега открытый текст не записывается в выходной файл.

### Encrypt-then-MAC

EtM использует формат `nonce (16 байт) || ciphertext || HMAC-SHA256 tag (32 байта)`. HMAC вычисляется как `HMAC(K_m, nonce || len(AAD) || AAD || ciphertext)`: nonce и AAD также защищены от подмены. Ключи `K_e` и `K_m` выводятся независимо из мастер-ключа с разными контекстными метками.

```bash
cryptocore --algorithm aes --mode etm --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output etm.bin --aad aabbccddeeff
cryptocore --algorithm aes --mode etm --decrypt --key 000102030405060708090a0b0c0d0e0f --input etm.bin --output etm_decrypted.txt --aad aabbccddeeff
```

### Тесты Sprint 6

```bash
python -m unittest discover -s tests -v
```

Добавлены тесты векторов AES-GCM из NIST SP 800-38D, пустого сообщения, полного блока, AAD, nonce нестандартной длины, модификации ciphertext/tag/AAD и Encrypt-then-MAC.


## Sprint 7: вывод ключей (KDF)

Добавлены `src/kdf/pbkdf2.py` (PBKDF2-HMAC-SHA256 с использованием HMAC из Sprint 5) и `src/kdf/hkdf.py` (контекстное разделение ключей по формуле задания; это не RFC 5869 HKDF).

```bash
cryptocore derive --password "My password" --iterations 200000 --length 32
cryptocore derive --password "My password" --salt a1b2c3d4 --iterations 100000 --length 32 --output derived.key
```

Без `--salt` создаётся случайная 16-байтовая соль. Вывод: `KEY_HEX SALT_HEX`. `--output` записывает только бинарный ключ. Увеличение числа итераций замедляет перебор паролей; выбирайте значение по требованиям и производительности системы.

## Sprint 8: документация и качество

Документы находятся в `docs/API.md`, `docs/USERGUIDE.md`, `docs/DEVELOPMENT.md`. Также добавлены `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, структурированные тесты и единый запуск:

```bash
python tests/run_tests.py
```

**Ограничение:** проект предназначен для обучения. Текущий файловый CLI загружает входной файл целиком; обработка файлов более 1 GiB потоками не реализована. Не используйте эту реализацию для защиты критичных данных.
