package config

import "testing"

func TestMaxPayloadSizeBounds(t *testing.T) {
	if MaxPayloadSize < MinPayloadSize {
		t.Errorf("MaxPayloadSize (%d) < MinPayloadSize (%d)", MaxPayloadSize, MinPayloadSize)
	}
	if MaxPayloadSize > 1024*1024 {
		t.Errorf("MaxPayloadSize (%d) unreasonably large for BLE", MaxPayloadSize)
	}
}

func TestDerivedOffsets(t *testing.T) {
	// Verify offsets are consistent with field sizes
	if NonceOffset != X25519KeySize {
		t.Errorf("NonceOffset = %d, want %d", NonceOffset, X25519KeySize)
	}
	if CtLenOffset != NonceOffset+GCMNonceSize {
		t.Errorf("CtLenOffset = %d, want %d", CtLenOffset, NonceOffset+GCMNonceSize)
	}
	if CiphertextStart != CtLenOffset+LenFieldSize {
		t.Errorf("CiphertextStart = %d, want %d", CiphertextStart, CtLenOffset+LenFieldSize)
	}
	if MinPayloadSize != X25519KeySize+GCMNonceSize+LenFieldSize+GCMTagSize+LenFieldSize {
		t.Errorf("MinPayloadSize = %d, inconsistent with field sizes", MinPayloadSize)
	}
}
