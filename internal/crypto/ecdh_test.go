package crypto

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestGenerateECDHKeypair(t *testing.T) {
	kp, err := GenerateECDHKeypair()
	if err != nil {
		t.Fatalf("GenerateECDHKeypair() error: %v", err)
	}
	if kp.PrivateKey == [32]byte{} {
		t.Error("private key is all zeros")
	}
	if kp.PublicKey == [32]byte{} {
		t.Error("public key is all zeros")
	}
}

func TestGenerateECDHKeypair_Unique(t *testing.T) {
	kp1, _ := GenerateECDHKeypair()
	kp2, _ := GenerateECDHKeypair()
	if kp1.PrivateKey == kp2.PrivateKey {
		t.Error("two generated keypairs have same private key")
	}
	if kp1.PublicKey == kp2.PublicKey {
		t.Error("two generated keypairs have same public key")
	}
}

func TestDeriveAESKey(t *testing.T) {
	kpA, _ := GenerateECDHKeypair()
	kpB, _ := GenerateECDHKeypair()

	keyAB, err := DeriveAESKey(kpA.PrivateKey, kpB.PublicKey[:])
	if err != nil {
		t.Fatalf("DeriveAESKey(A→B) error: %v", err)
	}

	keyBA, err := DeriveAESKey(kpB.PrivateKey, kpA.PublicKey[:])
	if err != nil {
		t.Fatalf("DeriveAESKey(B→A) error: %v", err)
	}

	if !bytes.Equal(keyAB, keyBA) {
		t.Error("ECDH shared secrets don't match (A→B ≠ B→A)")
	}

	if len(keyAB) != 32 {
		t.Errorf("derived key length = %d, want 32", len(keyAB))
	}
}

func TestDeriveAESKey_InvalidPeerKey(t *testing.T) {
	kp, _ := GenerateECDHKeypair()

	_, err := DeriveAESKey(kp.PrivateKey, []byte{1, 2, 3})
	if err == nil {
		t.Error("DeriveAESKey with 3-byte peer key should error")
	}
}

func TestDeriveAESKey_DifferentPeersGiveDifferentKeys(t *testing.T) {
	kpA, _ := GenerateECDHKeypair()
	kpB, _ := GenerateECDHKeypair()
	kpC, _ := GenerateECDHKeypair()

	keyAB, _ := DeriveAESKey(kpA.PrivateKey, kpB.PublicKey[:])
	keyAC, _ := DeriveAESKey(kpA.PrivateKey, kpC.PublicKey[:])

	if bytes.Equal(keyAB, keyAC) {
		t.Error("different peers should yield different AES keys")
	}
}

func mustRandBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read failed: %v", err)
	}
	return b
}

func TestEncryptDecryptAESGCM(t *testing.T) {
	key := mustRandBytes(t, 32)
	nonce := mustRandBytes(t, 12)

	plaintext := []byte("hello wifi credentials")

	ciphertext, err := EncryptAESGCM(key, nonce, plaintext)
	if err != nil {
		t.Fatalf("EncryptAESGCM error: %v", err)
	}

	if bytes.Equal(ciphertext, plaintext) {
		t.Error("ciphertext should differ from plaintext")
	}

	decrypted, err := DecryptAESGCM(key, nonce, ciphertext)
	if err != nil {
		t.Fatalf("DecryptAESGCM error: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("decrypted = %q, want %q", decrypted, plaintext)
	}
}

func TestDecryptAESGCM_WrongKey(t *testing.T) {
	key1 := mustRandBytes(t, 32)
	key2 := mustRandBytes(t, 32)
	nonce := mustRandBytes(t, 12)

	ciphertext, _ := EncryptAESGCM(key1, nonce, []byte("secret"))

	_, err := DecryptAESGCM(key2, nonce, ciphertext)
	if err == nil {
		t.Error("DecryptAESGCM with wrong key should error")
	}
}

func TestDecryptAESGCM_WrongNonce(t *testing.T) {
	key := mustRandBytes(t, 32)
	nonce1 := mustRandBytes(t, 12)
	nonce2 := mustRandBytes(t, 12)

	ciphertext, _ := EncryptAESGCM(key, nonce1, []byte("secret"))

	_, err := DecryptAESGCM(key, nonce2, ciphertext)
	if err == nil {
		t.Error("DecryptAESGCM with wrong nonce should error")
	}
}

func TestEncryptAESGCM_DifferentNonceDifferentCiphertext(t *testing.T) {
	key := mustRandBytes(t, 32)
	nonce1 := mustRandBytes(t, 12)
	nonce2 := mustRandBytes(t, 12)

	plaintext := []byte("same input")

	ct1, _ := EncryptAESGCM(key, nonce1, plaintext)
	ct2, _ := EncryptAESGCM(key, nonce2, plaintext)

	if bytes.Equal(ct1, ct2) {
		t.Error("different nonces should produce different ciphertext")
	}
}

func TestEncryptAESGCM_TamperedCiphertext(t *testing.T) {
	key := mustRandBytes(t, 32)
	nonce := mustRandBytes(t, 12)

	ciphertext, _ := EncryptAESGCM(key, nonce, []byte("hello"))
	// Flip a bit
	ciphertext[0] ^= 0xFF

	_, err := DecryptAESGCM(key, nonce, ciphertext)
	if err == nil {
		t.Error("tampered ciphertext should fail GCM authentication")
	}
}
