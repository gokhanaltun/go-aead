# go-aead

A small Go package containing AEAD encryption utilities and key derivation functions that I use across my own projects.

The goal is to avoid rewriting the same encryption, decryption, and key derivation code in different projects while keeping the API simple and straightforward.

The package currently provides:

- AES-256-GCM
- XChaCha20-Poly1305
- Random symmetric key generation
- HKDF-based symmetric key derivation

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

    ciphertext, err := aead.AES256GCMSeal(key, plaintext, additionalData)
    if err != nil {
        panic(err)
    }

    decrypted, err := aead.AES256GCMOpen(key, ciphertext, additionalData)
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

    ciphertext, err := aead.XChaCha20Poly1305Seal(key, plaintext, additionalData)
    if err != nil {
        panic(err)
    }

    decrypted, err := aead.XChaCha20Poly1305Open(key, ciphertext, additionalData)
    if err != nil {
        panic(err)
    }

    fmt.Println(string(decrypted))
}
```

## HKDF Key Derivation

The package provides HKDF-based symmetric key derivation using Go's standard `crypto/hkdf` package.

You can derive keys from existing secret material or generate the secret and salt automatically.

### Generate a key from existing secret and salt

Use `GenerateSymmetricKeyFromHKDF` when you already have the input key material and salt.

```go
package main

import (
    "crypto/sha512"
    "fmt"

    "github.com/gokhanaltun/go-aead"
)

func main() {
    secret, err := aead.GenerateRandomSymmetricKey(32)
    if err != nil {
        panic(err)
    }

    salt, err := aead.GenerateRandomSymmetricKey(32)
    if err != nil {
        panic(err)
    }

    info := []byte("dek")

    key, err := aead.GenerateSymmetricKeyFromHKDF(
        sha512.New,
        secret,
        salt,
        info,
        32,
    )
    if err != nil {
        panic(err)
    }

    fmt.Printf("%x\n", key)
}
```

### Generate a key with random secret and salt

Use `GenerateSymmetricKeyFromRandomHKDF` when you want the package to generate the secret and salt automatically.

```go
package main

import (
    "crypto/sha512"
    "fmt"

    "github.com/gokhanaltun/go-aead"
)

func main() {
    info := []byte("dek")

    secret, salt, key, err := aead.GenerateSymmetricKeyFromRandomHKDF(
        sha512.New,
        info,
        32,
    )
    if err != nil {
        panic(err)
    }

    fmt.Printf("Secret: %x\n", secret)
    fmt.Printf("Salt:   %x\n", salt)
    fmt.Printf("Key:    %x\n", key)
}
```

The function generates a 32-byte secret and a 32-byte salt, then derives the requested key using HKDF.

### Re-derive a previously generated key

To derive the same key again, use the original secret, salt, and info values.

```go
key, err := aead.GenerateSymmetricKeyFromHKDF(
    sha512.New,
    secret,
    salt,
    info,
    32,
)
if err != nil {
    panic(err)
}
```

The same inputs always produce the same derived key.

### HKDF parameters

- `h`: Hash function factory, such as `sha256.New` or `sha512.New`.
- `secret`: Input keying material (IKM).
- `salt`: Salt used during HKDF extraction.
- `info`: Context-specific information used during key expansion.
- `keySize`: Desired output key length in bytes.

The `info` parameter can be used to derive independent keys for different purposes from the same secret material.

For example, you can use different values such as `"dek"`, `"authentication"`, or `"encryption"` to derive keys for separate purposes.

**Important:** Store the original secret and salt securely if you need to derive the same key again. The `info` value must also remain unchanged.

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

- Keys and nonces are generated using Go's `crypto/rand`.
- AES-GCM uses Go's standard `crypto/aes` and `crypto/cipher` packages.
- XChaCha20-Poly1305 uses `golang.org/x/crypto`.
- HKDF uses Go's standard `crypto/hkdf` package.
- Nonces are generated internally for each encryption operation.
- Keep encryption keys and key derivation material secret and store them securely.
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