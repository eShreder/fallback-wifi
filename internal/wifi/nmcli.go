package wifi

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/fallback-wifi/wifi-scanner/internal/config"
)

const (
	runDir          = "/run/wifi-push"
	lastAppliedFile = "last-applied"
	reapplyInterval = 60 // seconds
	cmdTimeout      = 15 * time.Second
)

type lastApplied struct {
	SSID string  `json:"ssid"`
	Time float64 `json:"time"`
}

// WasRecentlyApplied checks if the same SSID was applied within the last 60 seconds.
func WasRecentlyApplied(ssid string) bool {
	path := filepath.Join(runDir, lastAppliedFile)
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}

	var la lastApplied
	if err := json.Unmarshal(data, &la); err != nil {
		return false
	}

	if la.SSID == ssid {
		elapsed := float64(time.Now().Unix()) - la.Time
		if elapsed < reapplyInterval {
			return true
		}
	}
	return false
}

func markApplied(ssid string) {
	if err := os.MkdirAll(runDir, 0700); err != nil {
		fmt.Printf("[WIFI] Warning: cannot create %s: %v\n", runDir, err)
		return
	}

	data, err := json.Marshal(lastApplied{
		SSID: ssid,
		Time: float64(time.Now().Unix()),
	})
	if err != nil {
		fmt.Printf("[WIFI] Warning: cannot marshal last-applied: %v\n", err)
		return
	}

	path := filepath.Join(runDir, lastAppliedFile)
	// Write atomically via temp file to prevent partial reads
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		fmt.Printf("[WIFI] Warning: cannot write last-applied: %v\n", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		fmt.Printf("[WIFI] Warning: atomic rename failed: %v\n", err)
	}
}

// MaskSSID returns a partially masked SSID for safe logging.
func MaskSSID(ssid string) string {
	if len(ssid) > 3 {
		return ssid[:3] + "***"
	}
	return "***"
}

// NmcliApplier implements WifiApplier using nmcli.
type NmcliApplier struct{}

// Apply connects to a WiFi network using nmcli.
// Validates SSID/PSK before applying.
// Uses 'connection add' with autoconnect to properly set security and
// avoid leaking PSK in /proc/pid/cmdline.
func (n *NmcliApplier) Apply(ssid, psk string) error {
	if err := config.ValidateSSID(ssid); err != nil {
		return fmt.Errorf("invalid SSID: %w", err)
	}
	if err := config.ValidatePSK(psk); err != nil {
		return fmt.Errorf("invalid PSK: %w", err)
	}

	masked := MaskSSID(ssid)
	fmt.Printf("[WIFI] Connecting to '%s'...\n", masked)

	connName := "wifi-push-" + config.SanitizeConnName(ssid)

	// Delete any existing connection with this name (ignore "not found" error)
	delCtx, delCancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer delCancel()
	if output, err := exec.CommandContext(delCtx, "nmcli", "connection", "delete", connName).CombinedOutput(); err != nil {
		// Only warn if it's not a "not found" error
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() != 10 {
			fmt.Printf("[WIFI] Warning: delete old connection: %s\n", string(output))
		}
	}

	// Create connection with explicit WPA-PSK security and autoconnect.
	// nmcli will write the PSK to a keyfile and NM will auto-activate.
	addCtx, addCancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer addCancel()
	args := []string{
		"connection", "add",
		"type", "wifi",
		"con-name", connName,
		"ssid", ssid,
		"wifi-sec.key-mgmt", "wpa-psk",
		"wifi-sec.psk", psk,
		"connection.autoconnect", "yes",
	}
	if output, err := exec.CommandContext(addCtx, "nmcli", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("failed to add connection: %s", string(output))
	}

	// Explicitly reload connection from disk so NM picks up the PSK
	reloadCtx, reloadCancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer reloadCancel()
	if err := exec.CommandContext(reloadCtx, "nmcli", "connection", "reload").Run(); err != nil {
		fmt.Printf("[WIFI] Warning: reload failed: %v\n", err)
	}

	// Activate the connection with --wait to block until connected or failed.
	// Use a separate longer timeout since nmcli --wait 30 itself waits up to 30s.
	activateCtx, activateCancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer activateCancel()
	cmd := exec.CommandContext(activateCtx, "nmcli", "--wait", "30", "connection", "up", connName)
	output, err := cmd.CombinedOutput()
	if err != nil {
		fmt.Printf("[WIFI] Failed to activate: %s\n", string(output))
		// Clean up the connection we just added
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), cmdTimeout)
		defer cleanupCancel()
		if out, delErr := exec.CommandContext(cleanupCtx, "nmcli", "connection", "delete", connName).CombinedOutput(); delErr != nil {
			fmt.Printf("[WIFI] Warning: cleanup delete failed: %s\n", string(out))
		}
		return fmt.Errorf("failed to activate connection: %s", string(output))
	}

	fmt.Printf("[WIFI] Connected to '%s'!\n", masked)
	markApplied(ssid)
	return nil
}

// ApplyWifi is a convenience function wrapping NmcliApplier.Apply.
// Deprecated: Use NmcliApplier directly for better testability.
func ApplyWifi(ssid, psk string) bool {
	return (&NmcliApplier{}).Apply(ssid, psk) == nil
}
