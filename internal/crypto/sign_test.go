package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/fallback-wifi/wifi-scanner/internal/keys"
)

func TestSignVerify_RSA(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	data := []byte("test data for signing")

	sig, err := Sign(priv, data)
	if err != nil {
		t.Fatalf("Sign(RSA) error: %v", err)
	}
	if len(sig) == 0 {
		t.Fatal("signature is empty")
	}

	trusted := []keys.TrustedKey{&keys.RSATrustedKey{Key: &priv.PublicKey}}
	if err := VerifySignature(data, sig, trusted); err != nil {
		t.Errorf("VerifySignature(RSA) error: %v", err)
	}
}

func TestSignVerify_Ed25519(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}

	data := []byte("test data for signing")

	sig, err := Sign(priv, data)
	if err != nil {
		t.Fatalf("Sign(Ed25519) error: %v", err)
	}
	if len(sig) != ed25519.SignatureSize {
		t.Fatalf("signature length = %d, want %d", len(sig), ed25519.SignatureSize)
	}

	trusted := []keys.TrustedKey{&keys.Ed25519TrustedKey{Key: pub}}
	if err := VerifySignature(data, sig, trusted); err != nil {
		t.Errorf("VerifySignature(Ed25519) error: %v", err)
	}
}

func TestVerifySignature_WrongKey(t *testing.T) {
	_, priv1, _ := ed25519.GenerateKey(rand.Reader)
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)

	data := []byte("signed by key1")
	sig, _ := Sign(priv1, data)

	trusted := []keys.TrustedKey{&keys.Ed25519TrustedKey{Key: pub2}}
	err := VerifySignature(data, sig, trusted)
	if err == nil {
		t.Error("VerifySignature with wrong key should fail")
	}
}

func TestVerifySignature_TamperedData(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)

	sig, _ := Sign(priv, []byte("original data"))

	trusted := []keys.TrustedKey{&keys.Ed25519TrustedKey{Key: pub}}
	err := VerifySignature([]byte("tampered data"), sig, trusted)
	if err == nil {
		t.Error("VerifySignature with tampered data should fail")
	}
}

func TestVerifySignature_EmptyTrustedKeys(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	sig, _ := Sign(priv, []byte("data"))

	err := VerifySignature([]byte("data"), sig, nil)
	if err == nil {
		t.Error("VerifySignature with no trusted keys should fail")
	}
}

func TestVerifySignature_MultipleTrustedKeys(t *testing.T) {
	pub1, _, _ := ed25519.GenerateKey(rand.Reader)
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)

	data := []byte("signed by key2")
	sig, _ := Sign(priv2, data)

	// key2 is second in the list — should still verify
	trusted := []keys.TrustedKey{
		&keys.Ed25519TrustedKey{Key: pub1},
		&keys.Ed25519TrustedKey{Key: pub2},
	}
	if err := VerifySignature(data, sig, trusted); err != nil {
		t.Errorf("VerifySignature with matching key in list: %v", err)
	}
}
