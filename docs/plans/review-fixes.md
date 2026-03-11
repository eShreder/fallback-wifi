# Fix all issues from code review (Round 2)

## Overview
- Fix 12 code issues found during 4-agent code review (QA, architect, security, senior dev)
- 4 CRITICAL (security/stability), 4 HIGH (hardening), 4 MEDIUM (code quality)
- Goal: make the project production-ready after Round 2 review

## Context (from review)
- Files involved: `internal/ble/scanner.go` (6 issues), `internal/wifi/nmcli.go` (2), `internal/push/peripheral_linux.go` (2), `internal/protocol/encrypt.go` (1), `internal/protocol/protocol.go` (1)
- Project: Go BLE WiFi credential push (X25519 ECDH + AES-256-GCM + SSH signatures)
- Existing tests: 37 (crypto, protocol, config) — all passing

## Development Approach
- **Testing approach**: Regular (fix first, then add/update tests)
- Complete each task fully before moving to the next
- Make small, focused changes
- **CRITICAL: every task MUST include new/updated tests** for code changes in that task
- **CRITICAL: all tests must pass before starting next task**
- **CRITICAL: update this plan file when scope changes during implementation**

## Testing Strategy
- **Unit tests**: required for every task with testable code changes
- Some fixes (BLE/D-Bus code) are hard to unit test — document why and add integration test notes
- For fixes in `ble/scanner.go` and `push/peripheral_linux.go`: focus on testing extracted helpers where possible

## Progress Tracking
- Mark completed items with `[x]` immediately when done
- Add newly discovered tasks with ➕ prefix
- Document issues/blockers with ⚠️ prefix

## Implementation Steps

### Task 1: Sanitize SSID for nmcli con-name (CRITICAL #1)
- [x] in `internal/wifi/nmcli.go:98`, replace `connName := "wifi-push-" + ssid` with a sanitized version (strip or replace `"`, `'`, `;`, `$`, `` ` ``, `|`, `&`, `\`, `<`, `>`, `(`, `)` chars)
- [x] add `SanitizeConnName(ssid string) string` helper in `internal/config/validate.go`
- [x] write tests for `SanitizeConnName` — normal SSID, SSID with metacharacters, unicode SSID
- [x] write test that `ApplyWifi` rejects empty SSID after sanitization
- [x] run tests — must pass before next task

### Task 2: Add BLE payload size limit (CRITICAL #2)
- [x] in `internal/ble/scanner.go:369`, after reading `raw`, add size check: reject if `len(raw) > MaxPayloadSize`
- [x] add `MaxPayloadSize = 16 * 1024` constant in `internal/config/constants.go`
- [x] add log message when payload rejected as too large
- [x] run tests — must pass before next task

### Task 3: Replace handshake/payload sleep with BLE notification (CRITICAL #3)
- [x] in `internal/ble/scanner.go:364`, remove `time.Sleep(payloadComputeWait)`
- [x] after writing handshake, subscribe to PropertiesChanged on payload characteristic
- [x] wait for `Value` property change signal (with timeout from task 4's context)
- [x] read payload only after notification received
- [x] remove `payloadComputeWait` constant (no longer needed)
- [x] run tests — must pass before next task

### Task 4: Add context.WithTimeout to connectAndRead (CRITICAL #4)
- [x] add `connectTimeout = 30 * time.Second` constant in `internal/ble/scanner.go`
- [x] create context with timeout at start of `connectAndRead()`
- [x] propagate context cancellation to D-Bus calls where possible
- [x] ensure cleanup (disconnect, RemoveDevice) runs even on timeout via `defer`
- [x] run tests — must pass before next task

### Task 5: Add exec.CommandContext timeouts for all nmcli calls (HIGH #5)
- [x] in `internal/wifi/nmcli.go`, add `cmdTimeout = 15 * time.Second` constant
- [x] replace all `exec.Command("nmcli", ...)` with `exec.CommandContext(ctx, "nmcli", ...)` using timeout context
- [x] in `internal/ble/scanner.go:482` (`isWifiConnected`), same: use `exec.CommandContext` with 10s timeout
- [x] write test for `isWifiConnected` timeout behavior (mock or helper extraction)
- [x] run tests — must pass before next task

### Task 6: Add rate limiting on invalid BLE handshakes (HIGH #7)
- [x] in `internal/push/peripheral_linux.go`, add `failedAttempts map[string]int` and `failedTime map[string]time.Time` to track per-device failures
- [x] in `WriteValue` (line 121), increment counter on invalid handshake; block device after 5 failures within 60s
- [x] add cleanup of old entries (similar to deviceSeen cleanup pattern)
- [x] write tests for rate limiting logic (extract to testable helper)
- [x] run tests — must pass before next task

### Task 7: Fix isWifiConnected parsing (HIGH #8)
- [x] in `internal/ble/scanner.go:489`, replace `strings.Contains(line, ":connected")` with split-based parsing
- [x] use `strings.SplitN(line, ":", 2)` and check `parts[1] == "connected"` exactly
- [x] write tests for `isWifiConnected` parsing — extract to pure function `parseNmcliDeviceState(output string) bool`
- [x] test cases: connected, disconnected, `wlan-mon0:connected` (should be false), empty output, malformed
- [x] run tests — must pass before next task

### Task 8: Replace magic numbers in encrypt.go (MEDIUM #9)
- [x] in `internal/protocol/encrypt.go:55-58`, replace `32` → `config.X25519KeySize`, `12` → `config.GCMNonceSize`
- [x] replace `44` → `config.X25519KeySize + config.GCMNonceSize`
- [x] verify existing protocol tests still pass
- [x] run tests — must pass before next task

### Task 9: Add error logging in PropertiesChanged handler (MEDIUM #10)
- [x] in `internal/ble/scanner.go:230-235`, add `fmt.Printf("[SCAN] getDeviceProperties error for %s: %v\n", path, err)` before `return`
- [x] run tests — must pass before next task

### Task 10: Handle unused TS field in WifiConfig (MEDIUM #11)
- [x] remove `TS` field from `WifiConfig` struct in `internal/protocol/protocol.go:17` if not needed
- [x] or: remove timestamp from JSON payload assembly in `internal/protocol/encrypt.go`
- [x] update protocol tests if struct changes
- [x] run tests — must pass before next task

### Task 11: Extract shared findAdapter to internal/bluez (MEDIUM #12)
- [x] create `internal/bluez/adapter.go` with shared `FindAdapter(conn *dbus.Conn) (dbus.ObjectPath, error)`
- [x] update `internal/ble/scanner.go:68-81` to use `bluez.FindAdapter()`
- [x] update `internal/push/peripheral_linux.go:197-212` to use `bluez.FindAdapter()`
- [x] remove duplicated `findAdapter()` from both files
- [x] write test for `FindAdapter` with mock or at minimum compile check
- [x] run tests — must pass before next task

### Task 12: Verify acceptance criteria
- [x] verify all 4 CRITICAL issues are resolved
- [x] verify all 4 HIGH issues are resolved
- [x] verify all 4 MEDIUM issues are resolved
- [x] run full test suite (`go test ./...`)
- [x] run `go vet ./...` — must be clean
- [x] verify no regressions in existing 37 tests

### Task 13: [Final] Update documentation
- [ ] update review docs if needed (mark issues as fixed)
- [ ] update README.md if any user-facing behavior changed

## Technical Details

### CRITICAL #1 — SSID sanitization
Replace unsafe chars with `-`, then deduplicate consecutive dashes:
```go
func SanitizeConnName(ssid string) string {
    var b strings.Builder
    for _, r := range ssid {
        if strings.ContainsRune(`"';$` + "`|&\\<>(){}[]", r) {
            b.WriteRune('-')
        } else {
            b.WriteRune(r)
        }
    }
    return b.String()
}
```

### CRITICAL #3 — BLE notification flow
After writing Pi's ephemeral key to handshake characteristic:
1. Subscribe to PropertiesChanged on payload characteristic's D-Bus path
2. Wait for signal where changed property is `Value` (Mac wrote encrypted payload)
3. Read the value from the signal directly (or re-read characteristic)
4. Bounded by context timeout from Task 4

### HIGH #7 — Rate limiting structure
```go
type handshakeRateLimit struct {
    mu       sync.Mutex
    failures map[string][]time.Time // device addr → timestamps of failures
}
```
Block if ≥5 failures in last 60s. Cleanup entries older than 60s on each check.

## Post-Completion

**Manual verification**:
- Test on actual Pi Zero 2W with BLE
- Verify nmcli connection works with sanitized con-name
- Test with SSID containing special characters
- Verify payload size rejection with oversized BLE write
- Test handshake notification flow end-to-end
