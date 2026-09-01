package wifi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/fallback-wifi/wifi-scanner/internal/config"
)

// runDir is a var so tests can point it at a temp directory.
var runDir = "/run/wifi-push"

const (
	lastAppliedFile = "last-applied"
	lastFailedFile  = "last-failed"
	reapplyInterval = 60 // seconds: dedup window after a successful apply
	failBackoff     = 60 // seconds: backoff window after a failed activation
	cmdTimeout      = 15 * time.Second
	activateTimeout = 45 * time.Second
	// waitDelay bounds cmd.Wait after the context kills nmcli, in case a
	// descendant process inherited the output pipes and keeps them open.
	waitDelay = 5 * time.Second
)

// stamp records a hashed credential set and when it was written.
// Only a hash is persisted so /run never holds the SSID in plaintext.
type stamp struct {
	Hash string  `json:"hash"`
	Time float64 `json:"time"`
}

// credentialHash produces a stable digest of the given parts.
func credentialHash(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0}) // unambiguous separator
	}
	return hex.EncodeToString(h.Sum(nil))
}

// stampFresh reports whether file holds the same hash written less than
// window seconds ago. A negative elapsed time (wall clock stepped backwards,
// common on RTC-less Pis around NTP sync) is treated as stale, so a clock
// step can never pin the stamp fresh forever.
func stampFresh(file, hash string, window float64) bool {
	data, err := os.ReadFile(filepath.Join(runDir, file))
	if err != nil {
		return false
	}
	var st stamp
	if err := json.Unmarshal(data, &st); err != nil {
		return false
	}
	if st.Hash != hash {
		return false
	}
	elapsed := float64(time.Now().Unix()) - st.Time
	return elapsed >= 0 && elapsed < window
}

func writeStamp(file, hash string) {
	if err := os.MkdirAll(runDir, 0700); err != nil {
		fmt.Printf("[WIFI] Warning: cannot create %s: %v\n", runDir, err)
		return
	}
	data, err := json.Marshal(stamp{Hash: hash, Time: float64(time.Now().Unix())})
	if err != nil {
		fmt.Printf("[WIFI] Warning: cannot marshal stamp: %v\n", err)
		return
	}
	path := filepath.Join(runDir, file)
	// Write atomically via temp file to prevent partial reads
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		fmt.Printf("[WIFI] Warning: cannot write %s: %v\n", file, err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		fmt.Printf("[WIFI] Warning: atomic rename failed: %v\n", err)
	}
}

// WasRecentlyApplied checks if the same SSID was applied within the last 60 seconds.
func WasRecentlyApplied(ssid string) bool {
	return stampFresh(lastAppliedFile, credentialHash(ssid), reapplyInterval)
}

func markApplied(ssid string) {
	writeStamp(lastAppliedFile, credentialHash(ssid))
}

// wasRecentlyFailed checks if this exact SSID+PSK pair failed to activate
// within the backoff window. Keyed by both values so a corrected PSK for the
// same SSID is retried immediately while a repeated bad push backs off.
func wasRecentlyFailed(ssid, psk string) bool {
	return stampFresh(lastFailedFile, credentialHash(ssid, psk), failBackoff)
}

func markFailed(ssid, psk string) {
	writeStamp(lastFailedFile, credentialHash(ssid, psk))
}

// MaskSSID returns a partially masked SSID for safe logging.
func MaskSSID(ssid string) string {
	r := []rune(ssid)
	if len(r) > 3 {
		return string(r[:3]) + "***"
	}
	return "***"
}

// runNmcli executes nmcli with the given args under a timeout derived from
// ctx. It returns combined output and an error annotated with timeout or
// cancellation context. Arguments are never included in the error (the PSK
// travels in them).
func runNmcli(ctx context.Context, timeout time.Duration, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, "nmcli", args...)
	cmd.WaitDelay = waitDelay
	out, err := cmd.CombinedOutput()
	if err != nil {
		switch {
		case errors.Is(cctx.Err(), context.DeadlineExceeded):
			err = fmt.Errorf("timed out after %v: %w", timeout, err)
		case errors.Is(cctx.Err(), context.Canceled):
			err = fmt.Errorf("canceled: %w", err)
		}
	}
	return string(out), err
}

// exitCode extracts the process exit code from an exec error, or -1 when the
// process did not run or did not exit normally.
func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// maskNmcli hides the SSID embedded in nmcli output (via the con-name or
// verbatim) before it reaches logs or returned errors.
func maskNmcli(output, connName, ssid, masked string) string {
	s := strings.TrimSpace(output)
	s = strings.ReplaceAll(s, connName, "wifi-push-"+masked)
	if ssid != "" {
		s = strings.ReplaceAll(s, ssid, masked)
	}
	return s
}

// unescapeTerse reverses nmcli terse-mode escaping (\: and \\).
func unescapeTerse(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// parseConnUUIDs extracts the UUIDs of profiles named connName from
// 'nmcli -t -f NAME,UUID connection show' output.
func parseConnUUIDs(output, connName string) []string {
	var uuids []string
	for _, line := range strings.Split(output, "\n") {
		i := strings.LastIndex(line, ":")
		if i < 0 {
			continue
		}
		name := unescapeTerse(line[:i])
		uuid := strings.TrimSpace(line[i+1:])
		if name == connName && len(uuid) == 36 {
			uuids = append(uuids, uuid)
		}
	}
	return uuids
}

// profileUUIDs lists the UUIDs of all NM profiles with the given con-name.
// NM allows duplicate names, so this can return more than one.
func profileUUIDs(ctx context.Context, connName string) ([]string, error) {
	out, err := runNmcli(ctx, cmdTimeout, "-t", "-f", "NAME,UUID", "connection", "show")
	if err != nil {
		return nil, fmt.Errorf("list connections: %w", err)
	}
	return parseConnUUIDs(out, connName), nil
}

// profileSSID returns the SSID stored in the profile with the given UUID.
func profileSSID(ctx context.Context, uuid string) (string, error) {
	out, err := runNmcli(ctx, cmdTimeout, "-g", "802-11-wireless.ssid", "connection", "show", "uuid", uuid)
	if err != nil {
		return "", fmt.Errorf("show connection: %w", err)
	}
	return unescapeTerse(strings.TrimSpace(out)), nil
}

// NmcliApplier implements WifiApplier using nmcli.
type NmcliApplier struct{}

// Apply connects to a WiFi network using nmcli.
//
// Order of operations is chosen so a failure at any step never leaves the
// device worse off than before: the new profile is added first, activation
// targets it by UUID (NM permits duplicate names, and name-based activation
// resolves to the first match), and stale profiles for the same SSID are
// removed only after the new one has actually activated.
//
// Note: PSK is briefly visible in /proc/pid/cmdline during the nmcli invocation.
func (n *NmcliApplier) Apply(ctx context.Context, ssid, psk string) error {
	if err := config.ValidateSSID(ssid); err != nil {
		return fmt.Errorf("invalid SSID: %w", err)
	}
	if err := config.ValidatePSK(psk); err != nil {
		return fmt.Errorf("invalid PSK: %w", err)
	}

	if wasRecentlyFailed(ssid, psk) {
		return fmt.Errorf("same credentials failed to activate within the last %ds, backing off", failBackoff)
	}

	masked := MaskSSID(ssid)
	fmt.Printf("[WIFI] Connecting to '%s'...\n", masked)

	connName := "wifi-push-" + config.SanitizeConnName(ssid)

	// Snapshot profiles already using this con-name, so the new one can be
	// told apart afterwards and stale ones removed once the add succeeded.
	before, err := profileUUIDs(ctx, connName)
	if err != nil {
		fmt.Printf("[WIFI] Warning: cannot list existing profiles: %v\n", err)
	}

	// Create the connection with explicit WPA-PSK security and autoconnect.
	// 'connection add' goes through NM's D-Bus API, so NM already holds the
	// profile and its PSK in memory — no 'connection reload' is needed. (It
	// would also fail here: NM's D-Bus bus policy denies
	// Settings.ReloadConnections to non-root callers outright; there is no
	// polkit action for it.)
	out, err := runNmcli(ctx, cmdTimeout, "connection", "add",
		"type", "wifi",
		"con-name", connName,
		"ssid", ssid,
		"wifi-sec.key-mgmt", "wpa-psk",
		"wifi-sec.psk", psk,
		"connection.autoconnect", "yes")
	if err != nil {
		// The old profile (if any) is still intact — nothing was deleted yet.
		return fmt.Errorf("failed to add connection: %w (output: %s)", err, maskNmcli(out, connName, ssid, masked))
	}

	// Identify the profile we just added.
	newUUID := ""
	after, err := profileUUIDs(ctx, connName)
	if err != nil {
		fmt.Printf("[WIFI] Warning: cannot list profiles after add: %v\n", err)
	} else {
		known := make(map[string]bool, len(before))
		for _, u := range before {
			known[u] = true
		}
		var fresh []string
		for _, u := range after {
			if !known[u] {
				fresh = append(fresh, u)
			}
		}
		if len(fresh) == 1 {
			newUUID = fresh[0]
		} else {
			fmt.Printf("[WIFI] Warning: expected 1 new profile, found %d; falling back to name-based activation\n", len(fresh))
		}
	}

	// Activate with --wait to block until connected or failed.
	// activateTimeout > the nmcli-internal 30s wait, so nmcli itself reports
	// the failure rather than being killed mid-wait.
	upArgs := []string{"--wait", "30", "connection", "up"}
	if newUUID != "" {
		upArgs = append(upArgs, "uuid", newUUID)
	} else {
		upArgs = append(upArgs, connName)
	}
	out, err = runNmcli(ctx, activateTimeout, upArgs...)
	if err != nil {
		fmt.Printf("[WIFI] Failed to activate: %v (%s)\n", err, maskNmcli(out, connName, ssid, masked))
		markFailed(ssid, psk)
		// Clean up the profile we just added so a broken one doesn't linger
		// with autoconnect. Prefer the exact UUID; fall back to the name.
		delArgs := []string{"connection", "delete"}
		if newUUID != "" {
			delArgs = append(delArgs, "uuid", newUUID)
		} else {
			delArgs = append(delArgs, connName)
		}
		if dout, derr := runNmcli(ctx, cmdTimeout, delArgs...); derr != nil && exitCode(derr) != 10 {
			fmt.Printf("[WIFI] Warning: cleanup delete failed: %v (%s)\n", derr, maskNmcli(dout, connName, ssid, masked))
		}
		return fmt.Errorf("failed to activate connection: %w (output: %s)", err, maskNmcli(out, connName, ssid, masked))
	}

	// Only now, with the new profile proven to work, remove stale profiles
	// for the same network — a push with bad credentials must never cost the
	// device its last working profile. Match on the stored SSID, not just the
	// con-name: sanitization is many-to-one, and a colliding name may belong
	// to a different network.
	for _, u := range before {
		storedSSID, serr := profileSSID(ctx, u)
		if serr != nil {
			fmt.Printf("[WIFI] Warning: cannot inspect stale profile: %v\n", serr)
			continue
		}
		if storedSSID != ssid {
			continue
		}
		if dout, derr := runNmcli(ctx, cmdTimeout, "connection", "delete", "uuid", u); derr != nil && exitCode(derr) != 10 {
			fmt.Printf("[WIFI] Warning: delete stale profile: %v (%s)\n", derr, maskNmcli(dout, connName, ssid, masked))
		}
	}

	fmt.Printf("[WIFI] Connected to '%s'!\n", masked)
	markApplied(ssid)
	return nil
}
