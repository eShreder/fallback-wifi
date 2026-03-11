package keys

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"testing"
)

// mockTrustedKey is a test-only implementation proving the TrustedKey interface
// is extensible to new key types without modifying existing code.
type mockTrustedKey struct {
	verifyResult bool
}

func (m *mockTrustedKey) Verify(data, sig []byte) bool { return m.verifyResult }
func (m *mockTrustedKey) Type() string                 { return "mock" }

// Compile-time interface check.
var _ TrustedKey = (*mockTrustedKey)(nil)
var _ TrustedKey = (*RSATrustedKey)(nil)
var _ TrustedKey = (*Ed25519TrustedKey)(nil)

func TestMockTrustedKey_ImplementsInterface(t *testing.T) {
	// A custom key type can be used wherever TrustedKey is expected.
	keys := []TrustedKey{
		&mockTrustedKey{verifyResult: true},
		&mockTrustedKey{verifyResult: false},
	}

	if keys[0].Type() != "mock" {
		t.Errorf("Type() = %q, want %q", keys[0].Type(), "mock")
	}
	if !keys[0].Verify(nil, nil) {
		t.Error("expected Verify to return true")
	}
	if keys[1].Verify(nil, nil) {
		t.Error("expected Verify to return false")
	}
}

func TestRSATrustedKey_Verify(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	data := []byte("test data")
	hash := sha256.Sum256(data)
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatal(err)
	}

	k := &RSATrustedKey{Key: &priv.PublicKey}
	if k.Type() != "rsa" {
		t.Errorf("Type() = %q, want %q", k.Type(), "rsa")
	}
	if !k.Verify(data, sig) {
		t.Error("Verify should succeed with correct signature")
	}
	if k.Verify([]byte("wrong data"), sig) {
		t.Error("Verify should fail with wrong data")
	}
}

func TestEd25519TrustedKey_Verify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	data := []byte("test data")
	sig := ed25519.Sign(priv, data)

	k := &Ed25519TrustedKey{Key: pub}
	if k.Type() != "ed25519" {
		t.Errorf("Type() = %q, want %q", k.Type(), "ed25519")
	}
	if !k.Verify(data, sig) {
		t.Error("Verify should succeed with correct signature")
	}
	if k.Verify([]byte("wrong data"), sig) {
		t.Error("Verify should fail with wrong data")
	}
}
