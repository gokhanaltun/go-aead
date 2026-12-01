package aead

import (
	"golang.org/x/crypto/chacha20poly1305"
)

func XChaCha20Poly1305Encrypt(key, plaintext, additionalData []byte) ([]byte, error) {
	if len(key) != chacha20poly1305.KeySize {
		return nil, ErrInvalidKeySize
	}

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}

	nonce, err := generateNonce(aead)
	if err != nil {
		return nil, err
	}

	ciphertext := aead.Seal(nonce, nonce, plaintext, additionalData)

	return ciphertext, nil
}

func XChaCha20Poly1305Decrypt(key, ciphertext, additionalData []byte) ([]byte, error) {
	if len(key) != chacha20poly1305.KeySize {
		return nil, ErrInvalidKeySize
	}

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}

	if len(ciphertext) < aead.NonceSize()+aead.Overhead() {
		return nil, ErrCiphertextShort
	}

	nonce, ct := ciphertext[:aead.NonceSize()], ciphertext[aead.NonceSize():]

	plaintext, err := aead.Open(nil, nonce, ct, additionalData)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}
