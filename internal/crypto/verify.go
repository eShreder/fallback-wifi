package crypto

import (
	"errors"
	"fmt"

	"github.com/fallback-wifi/wifi-scanner/internal/keys"
)

var ErrNoTrustedKey = errors.New("no trusted key matched signature")

// VerifySignature checks signature against trusted keys using each key's Verify method.
// Returns nil on first successful verification.
func VerifySignature(signedData, signature []byte, trustedKeys []keys.TrustedKey) error {
	for _, k := range trustedKeys {
		if k.Verify(signedData, signature) {
			return nil
		}
	}

	return fmt.Errorf("%w", ErrNoTrustedKey)
}
