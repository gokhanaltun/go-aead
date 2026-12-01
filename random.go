package aead

import (
	"crypto/cipher"
	"crypto/rand"
	"io"
)

func GenerateRandomSymmetricKey(size int) ([]byte, error) {
	return generateRandom(size)
}

func generateNonce(aead cipher.AEAD) ([]byte, error) {
	return generateRandom(aead.NonceSize())
}

func generateRandom(size int) ([]byte, error) {
	if size <= 0 {
		return nil, ErrInvalidSize
	}

	key := make([]byte, size)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}

	return key, nil
}
