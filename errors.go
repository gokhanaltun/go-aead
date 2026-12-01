package aead

import "errors"

var (
	ErrInvalidKeySize  = errors.New("aead: invalid key size")
	ErrInvalidSize     = errors.New("aead: invalid size")
	ErrCiphertextShort = errors.New("aead: ciphertext too short")
)
