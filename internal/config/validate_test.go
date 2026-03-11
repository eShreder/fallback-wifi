package config

import (
	"strings"
	"testing"
)

func TestValidateSSID(t *testing.T) {
	tests := []struct {
		name    string
		ssid    string
		wantErr string
	}{
		{"valid short", "Hi", ""},
		{"valid 32 bytes", strings.Repeat("a", 32), ""},
		{"empty", "", "cannot be empty"},
		{"too long", strings.Repeat("a", 33), "too long"},
		{"control char null", "test\x00net", "control character"},
		{"control char tab", "test\tnet", "control character"},
		{"control char del", "test\x7fnet", "control character"},
		{"unicode ok", "Net-WiFi", ""},
		{"spaces ok", "My Network", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateSSID(tt.ssid)
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("ValidateSSID(%q) = %v, want nil", tt.ssid, err)
				}
			} else {
				if err == nil {
					t.Errorf("ValidateSSID(%q) = nil, want error containing %q", tt.ssid, tt.wantErr)
				} else if !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("ValidateSSID(%q) = %v, want error containing %q", tt.ssid, err, tt.wantErr)
				}
			}
		})
	}
}

func TestValidatePSK(t *testing.T) {
	tests := []struct {
		name    string
		psk     string
		wantErr string
	}{
		{"valid 8 chars", "12345678", ""},
		{"valid 63 chars", strings.Repeat("a", 63), ""},
		{"too short", "1234567", "out of range"},
		{"too long", strings.Repeat("a", 64), "out of range"},
		{"empty", "", "out of range"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidatePSK(tt.psk)
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("ValidatePSK(%q) = %v, want nil", tt.psk, err)
				}
			} else {
				if err == nil {
					t.Errorf("ValidatePSK(%q) = nil, want error containing %q", tt.psk, tt.wantErr)
				} else if !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("ValidatePSK(%q) = %v, want error containing %q", tt.psk, err, tt.wantErr)
				}
			}
		})
	}
}
