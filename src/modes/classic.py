"""Educational AES-128 classic mode implementations (ECB/CBC/CFB/OFB/CTR).

The AES block primitive is provided by PyCryptodome; mode construction is
implemented here for the coursework requirements.
"""

BLOCK_SIZE = 16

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


