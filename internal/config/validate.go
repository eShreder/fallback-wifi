package config

import "fmt"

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

// ValidatePSK checks that PSK is within WPA2 bounds.
func ValidatePSK(psk string) error {
	if len(psk) < MinPSKLen || len(psk) > MaxPSKLen {
		return fmt.Errorf("PSK length %d out of range (must be %d–%d)", len(psk), MinPSKLen, MaxPSKLen)
	}
	return nil
}
