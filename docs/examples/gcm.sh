#!/usr/bin/env sh
set -eu
KEY=000102030405060708090a0b0c0d0e0f
python src/main.py --algorithm aes --mode gcm --encrypt --key "$KEY" --input plaintext.txt --output ciphertext.bin --aad aabbcc
python src/main.py --algorithm aes --mode gcm --decrypt --key "$KEY" --input ciphertext.bin --output recovered.txt --aad aabbcc
