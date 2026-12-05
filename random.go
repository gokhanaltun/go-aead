package aead

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"hash"
	"io"
)

func GenerateRandomSymmetricKey(size int) ([]byte, error) {
	return generateRandom(size)
}

func GenerateSymmetricKeyFromHKDF(h func() hash.Hash, secret, salt, info []byte, keySize int) ([]byte, error) {
	return hkdf.Key(h, secret, salt, string(info), keySize)
}

func GenerateSymmetricKeyFromRandomHKDF(h func() hash.Hash, info []byte, keySize int) (secret, salt, key []byte, err error) {
	secret, err = generateRandom(32)
	if err != nil {
		return nil, nil, nil, err
	}

	salt, err = generateRandom(32)
	if err != nil {
		return nil, nil, nil, err
	}

	key, err = hkdf.Key(h, secret, salt, string(info), keySize)
	if err != nil {
		return nil, nil, nil, err
	}

	return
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
