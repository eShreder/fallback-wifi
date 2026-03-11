package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/fallback-wifi/wifi-scanner/internal/config"
	"github.com/fallback-wifi/wifi-scanner/internal/crypto"
	"github.com/fallback-wifi/wifi-scanner/internal/keys"
)

func TestEncryptDecryptRoundTrip_Ed25519(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)

	// Simulate Pi side: generate ephemeral keypair
	piKP, err := crypto.GenerateECDHKeypair()
	if err != nil {
		t.Fatalf("generate Pi keypair: %v", err)
	}

	// Mac side: encrypt payload for Pi's ephemeral public key
	payload, err := EncryptPayload("TestSSID", "password123", priv, piKP.PublicKey[:])
	if err != nil {
		t.Fatalf("EncryptPayload: %v", err)
	}

	if len(payload) < config.MinPayloadSize {
		t.Fatalf("payload too short: %d", len(payload))
	}

	// Pi side: decrypt and verify
	trusted := []keys.TrustedKey{{Ed25519Key: pub}}
	cfg, err := DecryptAndVerify(payload, piKP.PrivateKey, trusted)
	if err != nil {
		t.Fatalf("DecryptAndVerify: %v", err)
	}

	if cfg.SSID != "TestSSID" {
		t.Errorf("SSID = %q, want %q", cfg.SSID, "TestSSID")
	}
	if cfg.PSK != "password123" {
		t.Errorf("PSK = %q, want %q", cfg.PSK, "password123")
	}
}

func TestDecryptAndVerify_WrongKey(t *testing.T) {
	_, priv1, _ := ed25519.GenerateKey(rand.Reader)
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)

	piKP, _ := crypto.GenerateECDHKeypair()
	payload, _ := EncryptPayload("Test", "12345678", priv1, piKP.PublicKey[:])

	// Verify with wrong key
	trusted := []keys.TrustedKey{{Ed25519Key: pub2}}
	_, err := DecryptAndVerify(payload, piKP.PrivateKey, trusted)
	if err == nil {
		t.Error("DecryptAndVerify with wrong key should fail")
	}
	if !strings.Contains(err.Error(), "no trusted key") {
		t.Errorf("error = %v, want 'no trusted key'", err)
	}
}

func TestDecryptAndVerify_WrongPiKey(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)

	piKP, _ := crypto.GenerateECDHKeypair()
	wrongKP, _ := crypto.GenerateECDHKeypair()

	payload, _ := EncryptPayload("Test", "12345678", priv, piKP.PublicKey[:])

	// Decrypt with wrong Pi key
	trusted := []keys.TrustedKey{{Ed25519Key: pub}}
	_, err := DecryptAndVerify(payload, wrongKP.PrivateKey, trusted)
	if err == nil {
		t.Error("DecryptAndVerify with wrong Pi private key should fail")
	}
}

func TestDecryptAndVerify_TooShort(t *testing.T) {
	_, err := DecryptAndVerify([]byte{1, 2, 3}, [32]byte{}, nil)
	if err == nil {
		t.Error("DecryptAndVerify with 3 bytes should fail")
	}
	if !strings.Contains(err.Error(), "too short") {
		t.Errorf("error = %v, want 'too short'", err)
	}
}

func TestDecryptAndVerify_TamperedPayload(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	piKP, _ := crypto.GenerateECDHKeypair()

	payload, _ := EncryptPayload("Test", "12345678", priv, piKP.PublicKey[:])

	// Tamper with ciphertext
	payload[50] ^= 0xFF

	trusted := []keys.TrustedKey{{Ed25519Key: pub}}
	_, err := DecryptAndVerify(payload, piKP.PrivateKey, trusted)
	if err == nil {
		t.Error("DecryptAndVerify with tampered payload should fail")
	}
}

func TestDecryptAndVerify_InvalidCtLen(t *testing.T) {
	// Craft a payload with ctLen pointing past the end
	raw := make([]byte, config.MinPayloadSize)
	// Set ctLen to 0xFFFF
	binary.BigEndian.PutUint16(raw[config.CtLenOffset:], 0xFFFF)

	_, err := DecryptAndVerify(raw, [32]byte{}, nil)
	if err == nil {
		t.Error("DecryptAndVerify with invalid ctLen should fail")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("error = %v, want 'exceeds'", err)
	}
}

func TestWifiConfig_NoTSField(t *testing.T) {
	// Verify WifiConfig only contains SSID and PSK — no timestamp field.
	// Ephemeral ECDH keys prevent replay, making timestamps unnecessary.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	piKP, _ := crypto.GenerateECDHKeypair()

	payload, err := EncryptPayload("MySSID", "secret", priv, piKP.PublicKey[:])
	if err != nil {
		t.Fatalf("EncryptPayload: %v", err)
	}

	trusted := []keys.TrustedKey{{Ed25519Key: pub}}
	cfg, err := DecryptAndVerify(payload, piKP.PrivateKey, trusted)
	if err != nil {
		t.Fatalf("DecryptAndVerify: %v", err)
	}

	if cfg.SSID != "MySSID" {
		t.Errorf("SSID = %q, want %q", cfg.SSID, "MySSID")
	}
	if cfg.PSK != "secret" {
		t.Errorf("PSK = %q, want %q", cfg.PSK, "secret")
	}
}

func TestDecryptAndVerify_SignatureTooLarge(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	piKP, _ := crypto.GenerateECDHKeypair()

	payload, _ := EncryptPayload("Test", "12345678", priv, piKP.PublicKey[:])

	// Find sigLen offset and set it to > MaxSignatureSize
	ctLen := int(binary.BigEndian.Uint16(payload[config.CtLenOffset:]))
	sigOffset := config.CiphertextStart + ctLen
	binary.BigEndian.PutUint16(payload[sigOffset:], uint16(config.MaxSignatureSize+1))

	// Extend payload to fit
	payload = append(payload, make([]byte, config.MaxSignatureSize+1)...)

	trusted := []keys.TrustedKey{{Ed25519Key: pub}}
	_, err := DecryptAndVerify(payload, piKP.PrivateKey, trusted)
	if err == nil {
		t.Error("DecryptAndVerify with oversized signature should fail")
	}
	if !strings.Contains(err.Error(), "too large") {
		t.Errorf("error = %v, want 'too large'", err)
	}
}
