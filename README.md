# go-aead

A small Go package containing AEAD encryption utilities that I use across my own projects.

The goal is to avoid rewriting the same encryption and decryption code in different projects while keeping the API simple and straightforward.

The package currently provides:

- AES-256-GCM
- XChaCha20-Poly1305
- Random symmetric key generation

## Installation

```bash
go get github.com/gokhanaltun/go-aead
```

## Usage

### Generate a symmetric key

Generate a cryptographically secure random key with the desired size.

```go
key, err := aead.GenerateRandomSymmetricKey(32)
if err != nil {
    panic(err)
}
```

Both AES-256-GCM and XChaCha20-Poly1305 require a 32-byte key.

### AES-256-GCM

```go
package main

import (
    "fmt"

    "github.com/gokhanaltun/go-aead"
)

func main() {
    key, err := aead.GenerateRandomSymmetricKey(32)
    if err != nil {
        panic(err)
    }

    plaintext := []byte("Hello, world!")
    additionalData := []byte("optional metadata")

    ciphertext, err := aead.AES256GCMEncrypt(key, plaintext, additionalData)
    if err != nil {
        panic(err)
    }

    decrypted, err := aead.AES256GCMDecrypt(key, ciphertext, additionalData)
    if err != nil {
        panic(err)
    }

    fmt.Println(string(decrypted))
}
```

### XChaCha20-Poly1305

```go
package main

import (
    "fmt"

    "github.com/gokhanaltun/go-aead"
)

func main() {
    key, err := aead.GenerateRandomSymmetricKey(32)
    if err != nil {
        panic(err)
    }

    plaintext := []byte("Hello, world!")
    additionalData := []byte("optional metadata")

    ciphertext, err := aead.XChaCha20Poly1305Encrypt(key, plaintext, additionalData)
    if err != nil {
        panic(err)
    }

    decrypted, err := aead.XChaCha20Poly1305Decrypt(key, ciphertext, additionalData)
    if err != nil {
        panic(err)
    }

    fmt.Println(string(decrypted))
}
```

## Additional Authenticated Data (AAD)

Both encryption algorithms support Additional Authenticated Data (AAD).

AAD is authenticated but not encrypted. It can be used to bind metadata to the ciphertext.

The same AAD must be provided during decryption. Otherwise, authentication will fail.

Pass `nil` when no additional authenticated data is needed.

## Ciphertext Format

The encryption functions return the nonce concatenated with the encrypted data and authentication tag.

```text
[ Nonce | Ciphertext | Authentication Tag ]
```

The nonce is generated internally during encryption, so callers do not need to generate or manage it separately.

## Errors

The package exposes the following sentinel errors:

- `ErrInvalidKeySize` — The provided key has an invalid length.
- `ErrInvalidSize` — The requested random byte size is invalid.
- `ErrCiphertextShort` — The ciphertext is too short to contain the nonce and authentication tag.

## Notes

- Keys are generated using Go's `crypto/rand`.
- Encryption and decryption use Go's standard cryptographic implementations and `golang.org/x/crypto`.
- Nonces are generated internally for each encryption operation.
- Keep encryption keys secret and store them securely.
- Nonces must never be reused with the same key.

## Testing

Run the tests with:

```bash
go test ./...
```

Check test coverage with:

```bash
go test -cover ./...
```
