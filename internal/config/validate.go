package config

import (
	"fmt"
	"strings"
)

// ValidateSSID checks that SSID is within IEEE 802.11 bounds and contains no control characters.
func ValidateSSID(ssid string) error {
	if len(ssid) == 0 {
		return fmt.Errorf("SSID cannot be empty")
	}
	if len(ssid) > MaxSSIDLen {
		return fmt.Errorf("SSID too long: %d bytes (max %d)", len(ssid), MaxSSIDLen)
	}
	for _, r := range ssid {
		if r < 32 || r == 127 {
			return fmt.Errorf("SSID contains invalid control character: U+%04X", r)
		}
	}
	return nil
}

// SanitizeConnName strips shell metacharacters from an SSID for use as an nmcli con-name.
// Dangerous characters are replaced with '-'.
func SanitizeConnName(ssid string) string {
	const metachars = `"';$` + "`|&\\<>(){}[]"
	var b strings.Builder
	b.Grow(len(ssid))
	for _, r := range ssid {
		if strings.ContainsRune(metachars, r) {
			b.WriteRune('-')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ValidatePSK checks that PSK is within WPA2 bounds and contains no control
// characters. Two legal forms exist: an 8–63 character passphrase, or exactly
// 64 hex digits (the raw 256-bit pre-shared key).
func ValidatePSK(psk string) error {
	if len(psk) == RawPSKHexLen {
		for _, r := range psk {
			if !isHexDigit(r) {
				return fmt.Errorf("64-character PSK must be all hex digits (raw key form), got U+%04X", r)
			}
		}
		return nil
	}
	if len(psk) < MinPSKLen || len(psk) > MaxPSKLen {
		return fmt.Errorf("PSK length %d out of range (must be %d–%d, or %d hex digits)", len(psk), MinPSKLen, MaxPSKLen, RawPSKHexLen)
	}
	for _, r := range psk {
		if r < 32 || r == 127 {
			return fmt.Errorf("PSK contains invalid control character: U+%04X", r)
		}
	}
	return nil
}

func isHexDigit(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

// SanitizeBLEName strips control characters and ANSI escape sequences from a
// BLE device name so it is safe to log.
func SanitizeBLEName(name string) string {
	// First strip ANSI escape sequences (ESC[ ... final byte)
	cleaned := stripANSI(name)
	// Then replace remaining control characters with '?'
	var b strings.Builder
	b.Grow(len(cleaned))
	for _, r := range cleaned {
		if r < 32 || r == 127 {
			b.WriteRune('?')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// stripANSI removes ANSI escape sequences (CSI sequences: ESC[ ... final byte).
func stripANSI(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		if i+1 < len(s) && s[i] == '\x1b' && s[i+1] == '[' {
			// Skip until final byte (0x40-0x7E)
			i += 2
			for i < len(s) && s[i] >= 0x20 && s[i] <= 0x3F {
				i++
			}
			if i < len(s) {
				i++ // skip final byte
			}
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
