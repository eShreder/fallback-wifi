package keys

import (
	"crypto"
	"fmt"
	"os"
	"runtime"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

// LoadPrivateKey loads an SSH private key from file.
// Prompts for passphrase if the key is encrypted.
// On non-Windows systems, warns if file permissions are too open.
func LoadPrivateKey(path string) (crypto.Signer, error) {
	// Check file permissions (skip on Windows)
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err == nil {
			perm := info.Mode().Perm()
			if perm&0077 != 0 {
				fmt.Printf("[KEYS] Warning: %s has permissions %04o (recommended: 0600)\n", path, perm)
			}
		}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	defer func() {
		for i := range data {
			data[i] = 0
		}
	}()

	key, err := ssh.ParseRawPrivateKey(data)
	if err != nil {
		if _, ok := err.(*ssh.PassphraseMissingError); ok {
			fmt.Printf("Passphrase for %s: ", path)
			passphrase, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Println()
			if err != nil {
				return nil, fmt.Errorf("read passphrase: %w", err)
			}
			// Clear passphrase from memory after use
			defer func() {
				for i := range passphrase {
					passphrase[i] = 0
				}
			}()
			key, err = ssh.ParseRawPrivateKeyWithPassphrase(data, passphrase)
			if err != nil {
				return nil, fmt.Errorf("decrypt private key: %w", err)
			}
		} else {
			return nil, fmt.Errorf("parse private key: %w", err)
		}
	}

	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("unsupported key type: %T (only RSA and Ed25519 are supported)", key)
	}

	return signer, nil
}
