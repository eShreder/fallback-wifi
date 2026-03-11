package ble

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// isWifiConnected checks if any WiFi interface is connected via nmcli.
func isWifiConnected() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "nmcli", "-t", "-f", "DEVICE,STATE", "dev").Output()
	if err != nil {
		fmt.Printf("[SCAN] Warning: nmcli check failed: %v (assuming WiFi down)\n", err)
		return false
	}
	return parseNmcliDeviceState(string(out))
}

// parseNmcliDeviceState parses nmcli -t -f DEVICE,STATE dev output and returns
// true if any wifi interface (wl* or wlan*) has state starting with "connected".
// This handles qualified states like "connected (site)" or "connected (externally)".
// Uses split-based parsing to avoid false positives from device names
// containing "connected" (e.g. "wlan-connected0:disconnected").
// Excludes monitor-mode interfaces (e.g. "wlan-mon0", "wlan0mon").
func parseNmcliDeviceState(output string) bool {
	for _, line := range strings.Split(output, "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		device, state := parts[0], parts[1]
		if strings.HasPrefix(device, "wl") && !strings.Contains(device, "mon") && strings.HasPrefix(state, "connected") {
			return true
		}
	}
	return false
}
