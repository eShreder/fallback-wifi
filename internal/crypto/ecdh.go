package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"

	"github.com/fallback-wifi/wifi-scanner/internal/config"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

// ECDHKeypair holds an X25519 ephemeral keypair.
type ECDHKeypair struct {
	PrivateKey [32]byte
	PublicKey  [32]byte
}

// GenerateECDHKeypair creates a new random X25519 keypair.
func GenerateECDHKeypair() (*ECDHKeypair, error) {
	var kp ECDHKeypair
	if _, err := rand.Read(kp.PrivateKey[:]); err != nil {
		return nil, fmt.Errorf("generate X25519 private key: %w", err)
	}
	curve25519.ScalarBaseMult(&kp.PublicKey, &kp.PrivateKey)
	return &kp, nil
}

// DeriveAESKey performs X25519 ECDH + HKDF-SHA256 to derive a 32-byte AES key.
func DeriveAESKey(privateKey [32]byte, peerPublicKey []byte) ([]byte, error) {
	if len(peerPublicKey) != 32 {
		return nil, fmt.Errorf("invalid peer public key length: %d", len(peerPublicKey))
	}

	var peerPub [32]byte
	copy(peerPub[:], peerPublicKey)

	sharedSecret, err := curve25519.X25519(privateKey[:], peerPub[:])
	if err != nil {
		return nil, fmt.Errorf("X25519 exchange: %w", err)
	}
	defer func() {
		for i := range sharedSecret {
			sharedSecret[i] = 0
		}
	}()

	hkdfReader := hkdf.New(sha256.New, sharedSecret, nil, []byte(config.HKDFInfo))
	aesKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdfReader, aesKey); err != nil {
		return nil, fmt.Errorf("HKDF derive: %w", err)
	}

	return aesKey, nil
}

// EncryptAESGCM encrypts plaintext with AES-256-GCM using the given key and nonce.
func EncryptAESGCM(key, nonce, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("GCM: %w", err)
	}

	return gcm.Seal(nil, nonce, plaintext, nil), nil
}

// DecryptAESGCM decrypts AES-256-GCM ciphertext with the given key and nonce.
func DecryptAESGCM(key, nonce, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("GCM: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("GCM decrypt: %w", err)
	}

	return plaintext, nil
}
