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

func TestSanitizeConnNameWithValidation(t *testing.T) {
	// Empty SSID is rejected by ValidateSSID before SanitizeConnName is reached.
	err := ValidateSSID("")
	if err == nil {
		t.Error("ValidateSSID(\"\") should reject empty SSID")
	}

	// SSID of all metacharacters passes validation (they're printable)
	// but produces a safe conn name of all dashes.
	allMeta := ";|&"
	if err := ValidateSSID(allMeta); err != nil {
		t.Fatalf("ValidateSSID(%q) unexpected error: %v", allMeta, err)
	}
	sanitized := SanitizeConnName(allMeta)
	if sanitized != "---" {
		t.Errorf("SanitizeConnName(%q) = %q, want %q", allMeta, sanitized, "---")
	}
}

func TestSanitizeConnName(t *testing.T) {
	tests := []struct {
		name string
		ssid string
		want string
	}{
		{"normal SSID", "MyNetwork", "MyNetwork"},
		{"spaces ok", "My Network", "My Network"},
		{"metachar semicolon", "net;rm -rf /", "net-rm -rf /"},
		{"metachar dollar", "net$HOME", "net-HOME"},
		{"metachar backtick", "net`cmd`", "net-cmd-"},
		{"metachar pipe", "net|cat", "net-cat"},
		{"metachar ampersand", "net&&cmd", "net--cmd"},
		{"metachar backslash", `net\path`, "net-path"},
		{"metachar angle brackets", "net<>foo", "net--foo"},
		{"metachar parens", "net(1)", "net-1-"},
		{"metachar braces", "net{1}", "net-1-"},
		{"metachar brackets", "net[1]", "net-1-"},
		{"metachar quotes", `net"'foo`, "net--foo"},
		{"all metacharacters", `"';$` + "`|&\\<>(){}[]", strings.Repeat("-", 16)},
		{"unicode ok", "Кафе-WiFi", "Кафе-WiFi"},
		{"empty string", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := SanitizeConnName(tt.ssid)
			if got != tt.want {
				t.Errorf("SanitizeConnName(%q) = %q, want %q", tt.ssid, got, tt.want)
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
		{"64 hex chars is the raw key form, not too long", strings.Repeat("a", 64), ""},
		{"64 non-hex chars", strings.Repeat("z", 64), "hex"},
		{"too long", strings.Repeat("a", 65), "out of range"},
		{"empty", "", "out of range"},
		{"control char null", "1234\x005678", "control character"},
		{"control char tab", "1234\t5678", "control character"},
		{"control char del", "1234\x7f5678", "control character"},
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

func TestSanitizeBLEName(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"normal name", "wifi-push-abc", "wifi-push-abc"},
		{"empty", "", ""},
		{"control chars", "dev\x00ice\x01", "dev?ice?"},
		{"tab and newline", "dev\tice\n", "dev?ice?"},
		{"DEL char", "dev\x7fice", "dev?ice"},
		{"ANSI red text", "\x1b[31mEVIL\x1b[0m", "EVIL"},
		{"ANSI cursor move", "\x1b[2Ahello", "hello"},
		{"unicode ok", "Устройство-1", "Устройство-1"},
		{"mixed ANSI and control", "\x1b[1mhi\x00\x1b[0m", "hi?"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := SanitizeBLEName(tt.in)
			if got != tt.want {
				t.Errorf("SanitizeBLEName(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestValidatePSKRawHexForm(t *testing.T) {
	hex64 := "18d514d9a7707fd5e5f8dd99b5c1d7208c6d0ac2dcd5bfb0deba16e7f962df6b"
	if len(hex64) != 64 {
		t.Fatalf("test setup: want 64 chars, got %d", len(hex64))
	}
	tests := []struct {
		name    string
		psk     string
		wantErr bool
	}{
		{"64 hex digits is the raw key form", hex64, false},
		{"64 hex uppercase", "ABCDEF" + hex64[6:], false},
		{"64 chars but not hex", "z" + hex64[1:], true},
		{"63 chars passphrase still fine", hex64[:63], false},
		{"65 chars out of range", hex64 + "a", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidatePSK(tt.psk)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidatePSK(%q) = %v, wantErr=%v", tt.psk, err, tt.wantErr)
			}
		})
	}
}
