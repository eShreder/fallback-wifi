package crypto

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
)

// Sign signs data using the provided crypto.Signer (RSA or Ed25519).
// For RSA: PKCS1v15 + SHA256. For Ed25519: pure Ed25519.
func Sign(signer crypto.Signer, data []byte) ([]byte, error) {
	switch k := signer.(type) {
	case *rsa.PrivateKey:
		hash := crypto.SHA256.New()
		hash.Write(data)
		return rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, hash.Sum(nil))
	case ed25519.PrivateKey:
		return ed25519.Sign(k, data), nil
	default:
		return nil, fmt.Errorf("unsupported key type for signing: %T", k)
	}
}
