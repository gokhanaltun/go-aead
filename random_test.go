package aead

import (
	"bytes"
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
