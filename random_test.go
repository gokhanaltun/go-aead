package aead

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"testing"
)

func TestGenerateRandomSymmetricKey(t *testing.T) {
	tests := []struct {
		name string
		size int
	}{
		{name: "AES-128", size: 16},
		{name: "AES-256", size: 32},
		{name: "XChaCha20-Poly1305", size: 32},
		{name: "Large key", size: 64},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := GenerateRandomSymmetricKey(tt.size)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if len(key) != tt.size {
				t.Fatalf("expected key length %d, got %d", tt.size, len(key))
			}
		})
	}
}

func TestGenerateRandomSymmetricKey_InvalidSize(t *testing.T) {
	tests := []struct {
		name string
		size int
	}{
		{name: "Zero", size: 0},
		{name: "Negative", size: -1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := GenerateRandomSymmetricKey(tt.size)

			if !errors.Is(err, ErrInvalidSize) {
				t.Fatalf("expected ErrInvalidSize, got %v", err)
			}

			if key != nil {
				t.Fatalf("expected nil key, got %v", key)
			}
		})
	}
}

func TestGenerateRandomSymmetricKey_Unique(t *testing.T) {
	key1, err := GenerateRandomSymmetricKey(32)
	if err != nil {
		t.Fatalf("unexpected error generating first key: %v", err)
	}

	key2, err := GenerateRandomSymmetricKey(32)
	if err != nil {
		t.Fatalf("unexpected error generating second key: %v", err)
	}

	if bytes.Equal(key1, key2) {
		t.Fatal("expected different keys, got identical keys")
	}
}

func TestGenerateSymmetricKeyFromHKDF(t *testing.T) {
	secret := []byte("test secret")
	salt := []byte("test salt")
	info := []byte("test info")

	tests := []struct {
		name    string
		keySize int
	}{
		{name: "AES-128", keySize: 16},
		{name: "AES-256", keySize: 32},
		{name: "Large key", keySize: 64},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := GenerateSymmetricKeyFromHKDF(
				sha256.New, secret, salt, info, tt.keySize,
			)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if len(key) != tt.keySize {
				t.Fatalf("expected key length %d, got %d", tt.keySize, len(key))
			}

			expected, err := hkdf.Key(
				sha256.New, secret, salt, string(info), tt.keySize,
			)
			if err != nil {
				t.Fatalf("unexpected reference HKDF error: %v", err)
			}

			if !bytes.Equal(key, expected) {
				t.Fatal("HKDF output does not match standard implementation")
			}
		})
	}
}

func TestGenerateSymmetricKeyFromHKDF_Deterministic(t *testing.T) {
	secret := []byte("test secret")
	salt := []byte("test salt")
	info := []byte("test info")

	key1, err := GenerateSymmetricKeyFromHKDF(
		sha256.New, secret, salt, info, 32,
	)
	if err != nil {
		t.Fatalf("unexpected error generating first key: %v", err)
	}

	key2, err := GenerateSymmetricKeyFromHKDF(
		sha256.New, secret, salt, info, 32,
	)
	if err != nil {
		t.Fatalf("unexpected error generating second key: %v", err)
	}

	if !bytes.Equal(key1, key2) {
		t.Fatal("expected identical keys for identical inputs")
	}
}

func TestGenerateSymmetricKeyFromRandomHKDF(t *testing.T) {
	secret, salt, key, err := GenerateSymmetricKeyFromRandomHKDF(
		sha256.New, []byte("test info"), 32,
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(secret) != 32 {
		t.Fatalf("expected secret length 32, got %d", len(secret))
	}

	if len(salt) != 32 {
		t.Fatalf("expected salt length 32, got %d", len(salt))
	}

	if len(key) != 32 {
		t.Fatalf("expected key length 32, got %d", len(key))
	}

	expected, err := GenerateSymmetricKeyFromHKDF(
		sha256.New, secret, salt, []byte("test info"), 32,
	)
	if err != nil {
		t.Fatalf("unexpected error regenerating key: %v", err)
	}

	if !bytes.Equal(key, expected) {
		t.Fatal("generated key does not match derived key")
	}
}

func TestGenerateSymmetricKeyFromRandomHKDF_Unique(t *testing.T) {
	secret1, salt1, key1, err := GenerateSymmetricKeyFromRandomHKDF(
		sha256.New, []byte("test info"), 32,
	)
	if err != nil {
		t.Fatalf("unexpected error generating first key: %v", err)
	}

	secret2, salt2, key2, err := GenerateSymmetricKeyFromRandomHKDF(
		sha256.New, []byte("test info"), 32,
	)
	if err != nil {
		t.Fatalf("unexpected error generating second key: %v", err)
	}

	if bytes.Equal(secret1, secret2) {
		t.Fatal("expected different secrets")
	}

	if bytes.Equal(salt1, salt2) {
		t.Fatal("expected different salts")
	}

	if bytes.Equal(key1, key2) {
		t.Fatal("expected different derived keys")
	}
}
