package config

import "testing"

func TestMaxPayloadSize(t *testing.T) {
	// MaxPayloadSize must be large enough for valid payloads but bounded.
	if MaxPayloadSize < MinPayloadSize {
		t.Errorf("MaxPayloadSize (%d) < MinPayloadSize (%d)", MaxPayloadSize, MinPayloadSize)
	}
	// 16 KiB is the expected limit.
	if MaxPayloadSize != 16*1024 {
		t.Errorf("MaxPayloadSize = %d, want %d", MaxPayloadSize, 16*1024)
	}
}

func TestPayloadSizeCheck(t *testing.T) {
	tests := []struct {
		name     string
		size     int
		wantPass bool
	}{
		{"empty payload", 0, true},
		{"normal payload", 256, true},
		{"at limit", MaxPayloadSize, true},
		{"over limit", MaxPayloadSize + 1, false},
		{"way over limit", 1024 * 1024, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pass := tt.size <= MaxPayloadSize
			if pass != tt.wantPass {
				t.Errorf("size %d: pass=%v, want %v", tt.size, pass, tt.wantPass)
			}
		})
	}
}
