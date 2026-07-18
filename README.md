# Crypto-OpenSSL — Modern Cryptography Toolkit in C

[![C11](https://img.shields.io/badge/standard-C11-blue.svg)]()
[![OpenSSL 3.x](https://img.shields.io/badge/OpenSSL-3.x-brightgreen.svg)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)]()

**Crypto-OpenSSL** is a modern cryptography toolkit written in C, built entirely on the **OpenSSL EVP API**. It serves as the C counterpart to the companion Python project pythoncry, allowing side-by-side comparison of the same cryptographic operations implemented in C vs Python.

> Built with OpenSSL 3.x EVP API — no hand-written crypto algorithms.


This project is the **C counterpart** to [**python-cryption**](https://github.com/xduwjj9831/python-cryption) — the same cryptographic operations implemented in C vs Python for side-by-side study.

| Compare | C (this repo) | [Python](https://github.com/xduwjj9831/python-cryption) |
|---------|---------------|--------------------------------------------------------|
| Repo | c-openssl-crypto | python-cryption |
| Crypto Lib | OpenSSL EVP API | cryptography + pycryptodome |
| Build | CMake + gcc | pip install |
| Memory | Manual (Buffer struct) | Automatic (bytes/bytearray) |
| Error | Return int code | Return tuple / raise exception |



---

## Features

| Category | Algorithms |
|----------|-----------|
| **Symmetric** | AES-128/192/256 (ECB, CBC, CTR, GCM), DES (ECB, CBC), 3DES (ECB, CBC), SM4 (ECB, CBC) |
| **Asymmetric** | RSA-2048/4096 key generation, OAEP/SHA-256 encrypt/decrypt, PEM import/export |
| **Hash** | MD5, SHA-1, SHA-256/384/512, SHA3-256, SM3 |
| **Key Derivation** | PBKDF2-HMAC-SHA256, HKDF (RFC 5869) |
| **Envelope** | Binary file envelope with structured header, hybrid RSA + symmetric encryption |
| **Encoding** | Hex, Base64 |

---

## Build

### Prerequisites
- **MSYS2 + MinGW64** with GCC (recommended on Windows)
- **OpenSSL 3.x** (development headers + libraries)
- **CMake** (optional, for cross-platform builds)

### Using build.bat (Windows, MSYS2 + MinGW)
`ash
cd openssl
build.bat
`

### Using CMake (cross-platform)
`ash
cd openssl
mkdir build_cmake && cd build_cmake
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build .
`

### Linux (direct gcc)
`ash
cd openssl
gcc -std=c11 -Wall -Wextra -I src src/*.c src/**/*.c -IC:/msys64/mingw64/bin/../include -LC:/msys64/mingw64/bin/../lib -lssl -lcrypto -o build/crypto_app
`

---

## Run

`ash
# Interactive CLI
build\crypto_app.exe

# Unit tests
build\crypto_test.exe
`

---

## Project Structure

`
openssl/
├── CMakeLists.txt          # CMake build config
├── build.bat               # Windows batch build (MSYS2)
├── .gitignore
├── README.md
├── src/
│   ├── main.c              # Entry point
│   ├── common.c / .h       # Types, error codes, Buffer, memory management
│   ├── cli/
│   │   ├── cli.c           # Interactive CLI (11 menu options)
│   │   └── cli.h
│   ├── crypto/
│   │   ├── cipher.c / .h   # Symmetric encryption (EVP_CIPHER)
│   │   ├── hash.c / .h     # Hashing (EVP_MD, one-shot + incremental)
│   │   ├── rsa.c / .h      # RSA keygen, OAEP encrypt/decrypt, PEM (EVP_PKEY)
│   │   └── kdf.c / .h      # PBKDF2, HKDF (RFC 5869)
│   ├── envelope/
│   │   ├── envelope.c / .h # Binary file envelope with structured header
│   └── util/
│       ├── hex.c / .h      # Hex encode/decode
│       ├── base64.c / .h   # Base64 encode/decode
│       └── file_io.c / .h  # File read/write/exists
└── src/test/
    └── test_all.c          # Unit tests (all modules)
`

---

## API Examples

### Symmetric Encryption (AES-GCM)
`c
#include "crypto/cipher.h"

CipherAlgo algo = CIPHER_AES_256_GCM;
Buffer key = BUF_INIT, iv = BUF_INIT, plain = BUF_INIT, cipher = BUF_INIT;

/* Allocate key (32 bytes) and IV (12 bytes) */
buffer_alloc(&key, 32); RAND_bytes(key.data, 32);
buffer_alloc(&iv,  12); RAND_bytes(iv.data,  12);

/* Set up plaintext */
uint8_t msg[] = "Hello, World!";
plain.data = msg; plain.len = strlen((char *)msg);

/* Encrypt (cipher includes GCM auth tag at the end) */
cipher_encrypt(algo, &key, &iv, &plain, &cipher);

/* Decrypt */
Buffer decrypted = BUF_INIT;
cipher_decrypt(algo, &key, &iv, &cipher, &decrypted);

buffer_free(&key); buffer_free(&iv);
buffer_free(&cipher); buffer_free(&decrypted);
`

### RSA Key Generation & OAEP Encryption
`c
#include "crypto/rsa.h"

RSAKeyPair *kp = NULL;
rsa_keygen(2048, 0, &kp);

Buffer plain = BUF_INIT, cipher = BUF_INIT, dec = BUF_INIT;
uint8_t msg[] = "Secret message";
plain.data = msg; plain.len = strlen((char *)msg);

/* Encrypt with public key */
rsa_encrypt(kp, &plain, &cipher, NULL);

/* Decrypt with private key */
rsa_decrypt(kp, &cipher, &dec, NULL);

/* Export PEM */
Buffer pub = BUF_INIT, priv = BUF_INIT;
rsa_get_public_pem(kp, &pub);
rsa_get_private_pem(kp, &priv);

rsa_keypair_free(kp);
buffer_free(&cipher); buffer_free(&dec);
buffer_free(&pub); buffer_free(&priv);
`

### PBKDF2 Key Derivation
`c
#include "crypto/kdf.h"

Buffer pw = BUF_INIT, salt = BUF_INIT, key = BUF_INIT;
pw.data = (uint8_t *)"my password"; pw.len = 11;
salt.data = (uint8_t *)"1234567890abcdef"; salt.len = 16;

kdf_pbkdf2(&pw, &salt, 100000, 32, &key);
buffer_free(&key);
`

---

## Design Principles

1. **Single Responsibility** — Each file does one thing
2. **Uniform Error Codes** — All functions return ErrorCode enum
3. **Memory Safety** — Buffer struct manages all memory with automatic cleanup
4. **Pure OpenSSL EVP API** — No hand-written crypto algorithms
5. **Testable** — Core functions have no global state, easy to unit test
6. **No leaking** — Buffer API ensures zero-clear on free for sensitive data

## Comparison with Python Counterpart

| Aspect | C (openssl/) | Python (pythoncry/) |
|--------|--------------|---------------------|
| Type System | Static, explicit | Dynamic, type hints |
| Memory | Manual alloc/free | Automatic GC |
| Build | CMake + gcc | pip install |
| Crypto Lib | OpenSSL native C API | cryptography + pycryptodome |
| Error Handling | Return int code | Raise exception / return tuple |
| Buffer | Buffer struct (ptr + len) | bytes / bytearray |
| Module | .h + .c file pairs | .py files + package |
| Interface | Function pointers + structs | Classes + methods |

---

## Requirements

- C11 compiler (GCC, Clang, MSVC)
- OpenSSL 3.x (development libraries)
- CMake >= 3.15 (optional)

---

## License

MIT
