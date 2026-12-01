package aead

import (
	"bytes"
	"errors"
	"testing"
)

func TestAES256GCMEncryptDecrypt(t *testing.T) {
	key, err := GenerateRandomSymmetricKey(32)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	tests := []struct {
		name           string
		plaintext      []byte
		additionalData []byte
	}{
		{
			name:           "Normal plaintext",
			plaintext:      []byte("Merhaba dünya!"),
			additionalData: []byte("header"),
		},
		{
			name:           "Empty plaintext",
			plaintext:      []byte{},
			additionalData: nil,
		},
		{
			name:           "Binary plaintext",
			plaintext:      []byte{0x00, 0x01, 0x02, 0xFF},
			additionalData: []byte{0xAA, 0xBB},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ciphertext, err := AES256GCMEncrypt(key, tt.plaintext, tt.additionalData)
			if err != nil {
				t.Fatalf("encryption failed: %v", err)
			}

			if bytes.Equal(ciphertext, tt.plaintext) {
				t.Fatal("ciphertext should differ from plaintext")
			}

			decrypted, err := AES256GCMDecrypt(key, ciphertext, tt.additionalData)
			if err != nil {
				t.Fatalf("decryption failed: %v", err)
			}

			if !bytes.Equal(decrypted, tt.plaintext) {
				t.Fatalf("decrypted plaintext mismatch: got %x, want %x", decrypted, tt.plaintext)
			}
		})
	}
}

func TestAES256GCMEncrypt_InvalidKeySize(t *testing.T) {
	tests := []struct {
		name string
		key  []byte
	}{
		{name: "Empty key", key: []byte{}},
		{name: "Short key", key: make([]byte, 16)},
		{name: "Long key", key: make([]byte, 64)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ciphertext, err := AES256GCMEncrypt(tt.key, []byte("plaintext"), nil)

			if !errors.Is(err, ErrInvalidKeySize) {
				t.Fatalf("expected ErrInvalidKeySize, got %v", err)
			}

			if ciphertext != nil {
				t.Fatal("expected nil ciphertext")
			}
		})
	}
}

func TestAES256GCMDecrypt_InvalidKeySize(t *testing.T) {
	ciphertext := make([]byte, 32)

	plaintext, err := AES256GCMDecrypt(make([]byte, 16), ciphertext, nil)

	if !errors.Is(err, ErrInvalidKeySize) {
		t.Fatalf("expected ErrInvalidKeySize, got %v", err)
	}

	if plaintext != nil {
		t.Fatal("expected nil plaintext")
	}
}

func TestAES256GCMDecrypt_CiphertextTooShort(t *testing.T) {
	key := make([]byte, 32)

	plaintext, err := AES256GCMDecrypt(key, []byte("short"), nil)

	if !errors.Is(err, ErrCiphertextShort) {
		t.Fatalf("expected ErrCiphertextShort, got %v", err)
	}

	if plaintext != nil {
		t.Fatal("expected nil plaintext")
	}
}

func TestAES256GCMDecrypt_InvalidAuthentication(t *testing.T) {
	key, err := GenerateRandomSymmetricKey(32)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	ciphertext, err := AES256GCMEncrypt(key, []byte("secret message"), []byte("header"))
	if err != nil {
		t.Fatalf("encryption failed: %v", err)
	}

	tests := []struct {
		name           string
		key            []byte
		ciphertext     []byte
		additionalData []byte
	}{
		{
			name:           "Wrong key",
			key:            make([]byte, 32),
			ciphertext:     ciphertext,
			additionalData: []byte("header"),
		},
		{
			name:           "Modified ciphertext",
			key:            key,
			ciphertext:     append([]byte(nil), ciphertext...),
			additionalData: []byte("header"),
		},
		{
			name:           "Wrong additional data",
			key:            key,
			ciphertext:     ciphertext,
			additionalData: []byte("wrong header"),
		},
	}

	// Modify one byte in the ciphertext.
	tests[1].ciphertext[len(tests[1].ciphertext)-1] ^= 0x01

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plaintext, err := AES256GCMDecrypt(tt.key, tt.ciphertext, tt.additionalData)

			if err == nil {
				t.Fatal("expected authentication failure")
			}

			if plaintext != nil {
				t.Fatal("expected nil plaintext")
			}
		})
	}
}

func TestAES256GCMEncrypt_Nonce(t *testing.T) {
	key, err := GenerateRandomSymmetricKey(32)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	ciphertext1, err := AES256GCMEncrypt(key, []byte("message"), nil)
	if err != nil {
		t.Fatalf("first encryption failed: %v", err)
	}

	ciphertext2, err := AES256GCMEncrypt(key, []byte("message"), nil)
	if err != nil {
		t.Fatalf("second encryption failed: %v", err)
	}

	nonceSize := 12 // AES-GCM default nonce size.

	if len(ciphertext1) < nonceSize || len(ciphertext2) < nonceSize {
		t.Fatal("ciphertext is shorter than nonce size")
	}

	nonce1 := ciphertext1[:nonceSize]
	nonce2 := ciphertext2[:nonceSize]

	if bytes.Equal(nonce1, nonce2) {
		t.Fatal("expected different nonces")
	}

	for i, ciphertext := range [][]byte{ciphertext1, ciphertext2} {
		plaintext, err := AES256GCMDecrypt(key, ciphertext, nil)
		if err != nil {
			t.Fatalf("decryption %d failed: %v", i+1, err)
		}

		if !bytes.Equal(plaintext, []byte("message")) {
			t.Fatalf("decryption %d returned unexpected plaintext", i+1)
		}
	}
}
