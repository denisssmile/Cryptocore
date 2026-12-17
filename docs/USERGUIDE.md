# CryptoCore — руководство пользователя

## 1. Что это за программа

CryptoCore — учебная консольная программа на Python. Она умеет:
- шифровать и расшифровывать файлы алгоритмом AES-128;
- считать SHA-256 и SHA3-256;
- создавать и проверять HMAC-SHA256;
- получать ключ из пароля с помощью PBKDF2;
- получать отдельные ключи для разных целей из мастер-ключа.

Программа запускается из терминала. Ввод и вывод файлов выполняется в бинарном режиме, поэтому поддерживаются не только текстовые, но и произвольные файлы.

> Это учебный проект, а не готовая замена проверенным средствам защиты. Не шифруйте им единственные копии важных данных.

## 2. Требования

- Python 3.10 или новее.
- pip.
- PyCryptodome версии 3.24.1 (устанавливается автоматически).
- Для некоторых внешних сравнений — OpenSSL.

Проверить Python:

```bash
python --version
```

Если команда `python` не найдена, на Windows попробуйте `py --version`, а на macOS/Linux — `python3 --version`.

## 3. Установка

Откройте терминал в корневой папке проекта — там, где лежат `pyproject.toml` и папка `src`.

### Windows PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
```

Если PowerShell запрещает запуск сценария активации, можно запустить программу через `.venv\Scripts\python.exe -m src.main` без активации.

### macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

Проверка установки:

```bash
cryptocore --help
```

Если команда `cryptocore` не распознаётся, используйте универсальный запуск:

```bash
python -m src.main --help
```

В дальнейшем ниже показана команда `cryptocore`. Если консольная команда не установилась, замените её на `python -m src.main`.

## 4. Быстрый первый запуск

Создайте тестовый файл:

```bash
echo "Hello CryptoCore" > plain.txt
```

Зашифруйте его в GCM:

```bash
cryptocore --algorithm aes --mode gcm --encrypt --key 000102030405060708090a0b0c0d0e0f --input plain.txt --output plain.enc
```

Расшифруйте:

```bash
cryptocore --algorithm aes --mode gcm --decrypt --key 000102030405060708090a0b0c0d0e0f --input plain.enc --output recovered.txt
```

Сравните исходный и восстановленный файлы:

```bash
# Windows PowerShell
Get-FileHash .\plain.txt -Algorithm SHA256
Get-FileHash .\recovered.txt -Algorithm SHA256

# macOS/Linux
cmp plain.txt recovered.txt
```

Одинаковые хеши (или отсутствие вывода у `cmp`) означают, что содержимое совпадает.

## 5. Шифрование и расшифрование

### Ключ AES-128

AES-128 использует ключ длиной 16 байт. При передаче в командной строке он задаётся в HEX — это 32 шестнадцатеричных символа. Пример ниже является демонстрационным ключом, не используйте его для реальных данных.

### Автоматическая генерация ключа

При шифровании можно не указывать `--key`:

```bash
cryptocore --algorithm aes --mode gcm --encrypt --input plain.txt --output plain.enc
```

CryptoCore создаст случайный ключ и напечатает его в терминале. **Сохраните этот ключ отдельно.** В зашифрованный файл ключ не записывается. Без него восстановить данные невозможно.

При расшифровании ключ нужно передать явно:

```bash
cryptocore --algorithm aes --mode gcm --decrypt --key ВСТАВЬТЕ_СОХРАНЕННЫЙ_HEX_КЛЮЧ --input plain.enc --output recovered.txt
```

### Поддерживаемые режимы

| Режим | Padding | Проверяет подмену? | Для чего нужен |
|---|---|---|---|
| ECB | PKCS#7 | Нет | Только демонстрация устройства AES |
| CBC | PKCS#7 | Нет | Учебный классический режим |
| CFB | Нет | Нет | Потоковый режим |
| OFB | Нет | Нет | Потоковый режим |
| CTR | Нет | Нет | Потоковый режим |
| GCM | Нет | Да | Шифрование и проверка целостности |
| EtM | Нет | Да | Шифрование плюс HMAC |

Для новых демонстраций выбирайте GCM. Не используйте ECB для защиты файлов. CBC/CFB/OFB/CTR не защищают от незаметного изменения ciphertext.

### Пример для классического режима CBC

```bash
cryptocore --algorithm aes --mode cbc --encrypt --key 000102030405060708090a0b0c0d0e0f --input plain.txt --output plain.cbc
cryptocore --algorithm aes --mode cbc --decrypt --key 000102030405060708090a0b0c0d0e0f --input plain.cbc --output recovered.txt
```

Для CBC/CFB/OFB/CTR при шифровании CryptoCore создаёт случайный 16-байтовый IV и помещает его в начало выходного файла. При расшифровании программа извлекает IV из файла. Если IV хранится отдельно, его можно передать через `--iv` в HEX.

ECB не использует IV.

### GCM и AAD

AAD (Additional Authenticated Data) — дополнительные данные, которые не шифруются, но защищаются тегом аутентификации. Например, это может быть идентификатор версии формата.

```bash
cryptocore --algorithm aes --mode gcm --encrypt --key 000102030405060708090a0b0c0d0e0f --input plain.txt --output plain.gcm --aad aabbcc
cryptocore --algorithm aes --mode gcm --decrypt --key 000102030405060708090a0b0c0d0e0f --input plain.gcm --output recovered.txt --aad aabbcc
```

Для расшифрования нужно указать то же AAD. Если изменить AAD, ciphertext или тег, проверка завершится ошибкой, а выходной файл с расшифрованными данными не должен быть записан.

Формат GCM-файла: `12 байт nonce || ciphertext || 16 байт tag`.

**Не повторяйте nonce с тем же ключом.** В обычном сценарии nonce генерируется программой автоматически.

### Encrypt-then-MAC (EtM)

```bash
cryptocore --algorithm aes --mode etm --encrypt --key 000102030405060708090a0b0c0d0e0f --input plain.txt --output plain.etm --aad aabbcc
cryptocore --algorithm aes --mode etm --decrypt --key 000102030405060708090a0b0c0d0e0f --input plain.etm --output recovered.txt --aad aabbcc
```

EtM использует AES-CTR для шифрования и HMAC-SHA256 для проверки целостности. Из мастер-ключа выводятся отдельные ключи шифрования и аутентификации. Формат файла: `16 байт nonce || ciphertext || 32 байта HMAC`.

## 6. Хеширование

Хеш — короткий отпечаток файла. Он позволяет сравнивать содержимое, но обычный хеш не использует секретный ключ и сам по себе не доказывает, кто создал файл.

```bash
cryptocore dgst --algorithm sha256 --input plain.txt
cryptocore dgst --algorithm sha3-256 --input plain.txt
```

Записать результат в файл:

```bash
cryptocore dgst --algorithm sha256 --input plain.txt --output plain.sha256
```

Формат вывода: `HASH_HEX имя_файла`. Также поддерживается чтение из стандартного ввода через `--input -`:

```bash
echo -n "abc" | cryptocore dgst --algorithm sha256 --input -
```

SHA-256 реализован в коде проекта. SHA3-256 берётся из стандартной библиотеки Python `hashlib`.

## 7. HMAC: проверка подлинности и целостности

HMAC — это код аутентификации сообщения, который вычисляется с секретным ключом. В отличие от обычного хеша, HMAC позволяет проверить, что данные не изменили и что проверяющий использует тот же секретный ключ.

Создание HMAC:

```bash
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input plain.txt --output plain.hmac
```

Проверка:

```bash
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input plain.txt --verify plain.hmac
```

При успехе выводится `[OK] HMAC verification successful`. При изменении файла или неправильном ключе проверка завершается с ошибкой и ненулевым кодом возврата.

## 8. Получение ключа из пароля (PBKDF2)

Пароль обычно слабее случайного ключа. PBKDF2 многократно применяет HMAC, чтобы сделать перебор пароля более затратным.

```bash
cryptocore derive --password "My password" --iterations 100000 --length 32
```

Если `--salt` не задан, создаётся случайная соль длиной 16 байт. Программа печатает две HEX-строки: сначала ключ, затем соль. Чтобы получить тот же ключ позднее, сохраните соль и используйте её:

```bash
cryptocore derive --password "My password" --salt ВСТАВЬТЕ_HEX_СОЛЬ --iterations 100000 --length 32
```

Запись сырых байтов ключа в файл:

```bash
cryptocore derive --password "My password" --iterations 100000 --length 32 --output derived.key
```

Команда также печатает ключ и соль в терминал. Не публикуйте их и не отправляйте вместе с зашифрованными данными.

**Осторожно:** пароль передаётся как аргумент командной строки и может сохраниться в истории терминала или быть виден локальным средствам мониторинга процессов. Не используйте этот способ для ввода реальных паролей.

## 9. Запуск тестов

Из корневой папки проекта с активированным виртуальным окружением:

```bash
python tests/run_tests.py
```

Или:

```bash
python -m unittest discover -s tests -v
```

Если возникает `No module named Crypto`, установите зависимости:

```bash
python -m pip install -e .
```

Не считайте тесты пройденными, если команда завершилась ошибкой. Сохраните полный вывод для отчёта.

## 10. Частые ошибки

| Сообщение/ситуация | Что проверить |
|---|---|
| `No module named Crypto` | Активировано ли виртуальное окружение; выполните `python -m pip install -e .` |
| `cryptocore` не распознана | Используйте `python -m src.main` или переустановите проект `python -m pip install -e .` |
| Неверная длина ключа | AES-128 требует 32 HEX-символа |
| Неверный HEX | Допустимы только символы `0-9`, `a-f`, `A-F`; число символов должно быть чётным |
| Входной файл не найден | Проверьте текущую папку и путь к файлу |
| `Authentication failed` | Проверьте ключ, AAD, nonce, ciphertext и tag; файл мог быть изменён |
| Неверный padding | Возможен неверный ключ или повреждённый файл; для ECB/CBC нет встроенной аутентификации |

## 11. Памятка по безопасности

1. Не храните ключ рядом с зашифрованным файлом.
2. Не используйте ECB для защиты данных.
3. Для аутентифицированного шифрования в рамках демонстрации используйте GCM или EtM.
4. Не повторяйте GCM nonce с тем же ключом.
5. Соль PBKDF2 не обязана быть секретной, но должна быть случайной и уникальной.
6. Не передавайте реальные пароли и ключи в публичные логи, скриншоты или презентацию.
7. Помните, что текущий CLI шифрования читает файл целиком в память. Очень большие файлы могут потребовать много RAM.
8. Проект не прошёл полный независимый криптографический аудит и не должен применяться для защиты критичных данных.

## 12. Краткая шпаргалка

```bash
# Помощь
cryptocore --help
cryptocore dgst --help
cryptocore derive --help

# Шифрование / расшифрование
cryptocore --algorithm aes --mode gcm --encrypt --key HEX --input in.txt --output out.enc
cryptocore --algorithm aes --mode gcm --decrypt --key HEX --input out.enc --output restored.txt

# Хеш и HMAC
cryptocore dgst --algorithm sha256 --input in.txt
cryptocore dgst --algorithm sha256 --hmac --key HEX --input in.txt
cryptocore dgst --algorithm sha256 --hmac --key HEX --input in.txt --verify expected.hmac

# Получение ключа из пароля
cryptocore derive --password "password" --iterations 100000 --length 32
```
