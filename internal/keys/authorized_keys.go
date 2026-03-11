package keys

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rsa"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
)

// TrustedKey holds a parsed public key with its type info.
type TrustedKey struct {
	RSAKey     *rsa.PublicKey
	Ed25519Key ed25519.PublicKey
}

// IsRSA returns true if this is an RSA key.
func (k *TrustedKey) IsRSA() bool { return k.RSAKey != nil }

// IsEd25519 returns true if this is an Ed25519 key.
func (k *TrustedKey) IsEd25519() bool { return k.Ed25519Key != nil }

// LoadAuthorizedKeys parses SSH authorized_keys file and returns trusted public keys.
// Supports RSA and Ed25519 keys.
func LoadAuthorizedKeys(path string) ([]TrustedKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open authorized_keys: %w", err)
	}
	defer f.Close()

	var (
		keys           []TrustedKey
		skippedParse   int
		skippedUnsup   int
	)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			skippedParse++
			continue
		}

		cpk, ok := pubKey.(ssh.CryptoPublicKey)
		if !ok {
			skippedUnsup++
			continue
		}
		cryptoKey := cpk.CryptoPublicKey()

		switch k := cryptoKey.(type) {
		case *rsa.PublicKey:
			keys = append(keys, TrustedKey{RSAKey: k})
		case ed25519.PublicKey:
			keys = append(keys, TrustedKey{Ed25519Key: k})
		default:
			skippedUnsup++
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read authorized_keys: %w", err)
	}

	if skippedParse > 0 || skippedUnsup > 0 {
		fmt.Printf("[KEYS] Skipped %d unparseable + %d unsupported key(s)\n", skippedParse, skippedUnsup)
	}

	return keys, nil
}
