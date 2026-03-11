package push

import (
	"errors"
	"testing"
)

func mockEncrypt(key []byte) ([]byte, error) {
	return append([]byte("encrypted:"), key...), nil
}

func failEncrypt(key []byte) ([]byte, error) {
	return nil, errors.New("encrypt failed")
}

func TestProcessHandshake_ValidKey(t *testing.T) {
	rl := newHandshakeRateLimit()
	key := make([]byte, 32)
	result := processHandshake("central-1", key, rl, mockEncrypt)

	if result.err != nil {
		t.Fatalf("unexpected error: %v", result.err)
	}
	if result.blocked {
		t.Fatal("should not be blocked")
	}
	if result.payload == nil {
		t.Fatal("payload should not be nil")
	}
}

func TestProcessHandshake_InvalidKeyLength(t *testing.T) {
	rl := newHandshakeRateLimit()
	key := make([]byte, 16) // wrong length
	result := processHandshake("central-1", key, rl, mockEncrypt)

	if result.err == nil {
		t.Fatal("expected error for invalid key length")
	}
	if result.blocked {
		t.Fatal("should not be blocked on first failure")
	}
}

func TestProcessHandshake_RateLimitBlocksAfterFailures(t *testing.T) {
	rl := newHandshakeRateLimit()
	id := "central-bad"
	badKey := make([]byte, 10)

	// Send enough invalid handshakes to trigger rate limit
	for i := 0; i < maxHandshakeFailures; i++ {
		result := processHandshake(id, badKey, rl, mockEncrypt)
		if result.blocked {
			t.Fatalf("should not be blocked at attempt %d", i)
		}
	}

	// Next attempt should be blocked
	result := processHandshake(id, badKey, rl, mockEncrypt)
	if !result.blocked {
		t.Fatal("should be blocked after max failures")
	}

	// A different central should not be blocked
	goodKey := make([]byte, 32)
	result = processHandshake("central-good", goodKey, rl, mockEncrypt)
	if result.blocked {
		t.Fatal("different central should not be blocked")
	}
	if result.err != nil {
		t.Fatalf("different central should succeed: %v", result.err)
	}
}

func TestProcessHandshake_EncryptionError(t *testing.T) {
	rl := newHandshakeRateLimit()
	key := make([]byte, 32)
	result := processHandshake("central-1", key, rl, failEncrypt)

	if result.err == nil {
		t.Fatal("expected encryption error")
	}
	if result.blocked {
		t.Fatal("should not be blocked")
	}
}

func TestProcessHandshake_NilRateLimiter(t *testing.T) {
	key := make([]byte, 32)
	result := processHandshake("central-1", key, nil, mockEncrypt)

	if result.err != nil {
		t.Fatalf("unexpected error: %v", result.err)
	}
	if result.payload == nil {
		t.Fatal("payload should not be nil")
	}
}
