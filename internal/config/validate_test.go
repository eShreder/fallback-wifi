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
