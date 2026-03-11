package push

import "fmt"

// handshakeResult represents the outcome of processing a handshake.
type handshakeResult struct {
	payload []byte
	err     error
	blocked bool
}

// processHandshake contains the core handshake logic shared across platforms.
// It checks rate limiting, validates the key, and encrypts the payload.
func processHandshake(id string, key []byte, rl *handshakeRateLimit, encrypt EncryptFunc) handshakeResult {
	if rl != nil && rl.isBlocked(id) {
		return handshakeResult{blocked: true, err: fmt.Errorf("rate limited")}
	}

	if len(key) != 32 {
		if rl != nil {
			rl.recordFailure(id)
		}
		return handshakeResult{err: fmt.Errorf("invalid key length: %d", len(key))}
	}

	payload, err := encrypt(key)
	if err != nil {
		return handshakeResult{err: fmt.Errorf("encryption: %w", err)}
	}

	return handshakeResult{payload: payload}
}
