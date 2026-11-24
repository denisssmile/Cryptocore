# CryptoCore

CryptoCore — консольная программа для шифрования и расшифрования файлов с помощью AES-128.

## Возможности

- AES-128, режимы ECB, CBC, CFB, OFB и CTR.
- Режимы ECB и CBC используют дополнение PKCS#7.
- Режимы CFB, OFB и CTR обрабатывают неполные последние блоки без дополнения.
- Для CBC/CFB/OFB/CTR при шифровании генерируется случайный IV через `os.urandom(16)`.
- IV записывается в первые 16 байт выходного файла.
- При расшифровании IV можно прочитать из файла или передать через `--iv`.

## Требования

- Python 3.10+
- pycryptodome

## Установка

```bash
python -m pip install -r requirements.txt
```

## Запуск

Ключ AES-128 задаётся HEX-строкой длиной 32 символа.

### ECB

```bash
python src/main.py --algorithm aes --mode ecb --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output ciphertext.bin
python src/main.py --algorithm aes --mode ecb --decrypt --key 000102030405060708090a0b0c0d0e0f --input ciphertext.bin --output decrypted.txt
```

### CBC, CFB, OFB и CTR

При шифровании IV генерируется автоматически и добавляется в начало выходного файла:

```bash
python src/main.py --algorithm aes --mode cbc --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output ciphertext.bin
```

Для расшифрования IV автоматически читается из первых 16 байт файла:

```bash
python src/main.py --algorithm aes --mode cbc --decrypt --key 000102030405060708090a0b0c0d0e0f --input ciphertext.bin --output decrypted.txt
```

Если шифротекст не содержит IV (например, создан OpenSSL), его можно передать явно:

```bash
python src/main.py --algorithm aes --mode cbc --decrypt --key 000102030405060708090a0b0c0d0e0f --iv AABBCCDDEEFF00112233445566778899 --input ciphertext_without_iv.bin --output decrypted.txt
```

Для CFB, OFB и CTR замени `cbc` на нужное имя режима.

## Тестирование

```bash
python -m unittest discover -s tests -v
```

## Совместимость с OpenSSL

Для проверки совместимости используй одинаковые ключ, IV и входные данные. Пример CBC: сначала извлеки первые 16 байт (IV) из файла, созданного CryptoCore, затем сравни расшифрование с OpenSSL. Для OpenSSL-to-CryptoCore передавай IV через `--iv`, поскольку OpenSSL обычно сохраняет только шифротекст.

Команды OpenSSL:

```bash
openssl enc -aes-128-cbc -d -K 000102030405060708090A0B0C0D0E0F -iv AABBCCDDEEFF00112233445566778899 -in ciphertext_without_iv.bin -out openssl_decrypted.txt
openssl enc -aes-128-cbc -K 000102030405060708090A0B0C0D0E0F -iv AABBCCDDEEFF00112233445566778899 -in plaintext.txt -out openssl_ciphertext.bin
```

Для каждого из CBC, CFB, OFB и CTR повтори проверку, заменив название режима в параметрах OpenSSL. Для CFB используй `-aes-128-cfb`, для OFB — `-aes-128-ofb`, для CTR — `-aes-128-ctr` (если сборка OpenSSL поддерживает соответствующий cipher).

> Примечание: реализация режимов и обработка IV предназначены для учебного задания Sprint 2. ECB не рекомендуется для защиты реальных данных.
