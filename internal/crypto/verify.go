package crypto

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/fallback-wifi/wifi-scanner/internal/keys"
)

var ErrNoTrustedKey = errors.New("no trusted key matched signature")

// VerifySignature checks RSA PKCS1v15+SHA256 or Ed25519 signature against trusted keys.
// Returns nil on first successful verification.
func VerifySignature(signedData, signature []byte, trustedKeys []keys.TrustedKey) error {
	hash := sha256.Sum256(signedData)

	for _, k := range trustedKeys {
		if k.IsRSA() {
			err := rsa.VerifyPKCS1v15(k.RSAKey, crypto.SHA256, hash[:], signature)
			if err == nil {
				return nil
			}
		} else if k.IsEd25519() {
			if ed25519.Verify(k.Ed25519Key, signedData, signature) {
				return nil
			}
		}
	}

	return fmt.Errorf("%w", ErrNoTrustedKey)
}
