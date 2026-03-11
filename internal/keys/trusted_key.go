package keys

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
)

// TrustedKey represents a public key that can verify signatures.
type TrustedKey interface {
	Verify(data, sig []byte) bool
	Type() string
}

// RSATrustedKey implements TrustedKey for RSA public keys.
type RSATrustedKey struct {
	Key *rsa.PublicKey
}

func (k *RSATrustedKey) Verify(data, sig []byte) bool {
	hash := sha256.Sum256(data)
	return rsa.VerifyPKCS1v15(k.Key, crypto.SHA256, hash[:], sig) == nil
}

func (k *RSATrustedKey) Type() string { return "rsa" }

// Ed25519TrustedKey implements TrustedKey for Ed25519 public keys.
type Ed25519TrustedKey struct {
	Key ed25519.PublicKey
}

func (k *Ed25519TrustedKey) Verify(data, sig []byte) bool {
	if len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(k.Key, data, sig)
}

func (k *Ed25519TrustedKey) Type() string { return "ed25519" }
