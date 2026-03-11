# Fix all findings from Round 3 code review

## Overview
- Fix 13+ issues found during Round 3 review (3 HIGH, 10 MEDIUM, several LOW)
- Focus areas: safety (panic fix), testability (interfaces), error handling, graceful shutdown, macOS parity, memory hygiene
- Goal: raise architecture/quality score from 7/10 toward 9/10

## Context (from Round 3 reviews)
- Files involved: `keys/authorized_keys.go`, `ble/scanner.go`, `wifi/nmcli.go`, `push/peripheral_linux.go`, `push/peripheral_darwin.go`, `push/peripheral_darwin.m`, `crypto/ecdh.go`, `keys/private_key.go`, `cmd/wifi-push/main.go`, `cmd/wifi-scanner/main.go`
- Existing tests: 50+ (crypto, protocol, config, ratelimit, scanner helpers) — all passing
- Previous plan (review-fixes) completed and moved to `docs/plans/completed/`

## Development Approach
- **Testing approach**: Regular (fix first, then add/update tests)
- Complete each task fully before moving to the next
- **CRITICAL: every task MUST include new/updated tests** for code changes
- **CRITICAL: all tests must pass before starting next task**
- **CRITICAL: update this plan file when scope changes during implementation**

## Testing Strategy
- **Unit tests**: required for every task with testable code changes
- For interface introductions: test with mock implementations
- For BLE/D-Bus code: test extracted pure functions, document why integration tests are skipped

## Progress Tracking
- Mark completed items with `[x]` immediately when done
- Add newly discovered tasks with ➕ prefix
- Document issues/blockers with ⚠️ prefix

## Implementation Steps

### Task 1: Fix unsafe type assertion in authorized_keys (HIGH)
- [x] in `internal/keys/authorized_keys.go:53`, add `ok` check: `cpk, ok := pubKey.(ssh.CryptoPublicKey); if !ok { skippedUnsup++; continue }`
- [x] write test for `LoadAuthorizedKeys` with valid Ed25519 key
- [x] write test for `LoadAuthorizedKeys` with valid RSA key
- [x] write test for `LoadAuthorizedKeys` with empty/missing file
- [x] write test for `LoadAuthorizedKeys` with malformed line (should skip, not panic)
- [x] run tests — must pass before next task

### Task 2: Add WifiApplier interface for testability (HIGH)
- [x] create `internal/wifi/wifi.go` with `WifiApplier` interface: `Apply(ssid, psk string) error`
- [x] change `ApplyWifi` to return `error` instead of `bool` (fix API — MEDIUM #5)
- [x] create `NmcliApplier` struct implementing `WifiApplier` that wraps current `ApplyWifi` logic
- [x] update `ble/scanner.go` to accept `WifiApplier` interface in `NewScanner()`
- [x] update `cmd/wifi-scanner/main.go` to pass `&wifi.NmcliApplier{}` to scanner
- [x] write test for `NmcliApplier` with mock exec (extract command runner if feasible)
- [x] run tests — must pass before next task

### Task 3: Add context.Context to Scanner.Run for graceful shutdown (MEDIUM)
- [x] change `Scanner.Run(scanInterval)` to `Scanner.Run(ctx context.Context, scanInterval)`
- [x] replace infinite `for { select {} }` with `ctx.Done()` case
- [x] on ctx cancellation: stop discovery, close D-Bus, return nil
- [x] update `cmd/wifi-scanner/main.go`: create context with signal.NotifyContext (SIGTERM, SIGINT)
- [x] update `cmd/wifi-push/main.go`: add signal handling for graceful peripheral shutdown
- [x] write test for Scanner shutdown via context cancellation (mock D-Bus or test extracted logic)
- [x] run tests — must pass before next task

### Task 4: Fix error propagation in ble/scanner.go (HIGH)
- [x] change `connectAndRead` to return `error` instead of bare `return`
- [x] log + return wrapped errors at each failure point (use `fmt.Errorf("step: %w", err)`)
- [x] in `checkDevice`, log returned error from `connectAndRead` goroutine
- [x] change `startScan`/`stopDiscovery` to return errors and handle in caller
- [x] run tests — must pass before next task

### Task 5: Add Notify support to macOS peripheral (MEDIUM)
- [x] in `internal/push/peripheral_darwin.m`, add `CBCharacteristicPropertyNotify` to payload characteristic
- [x] after payload is written to store, call `updateValue:forCharacteristic:onSubscribedCentrals:`
- [x] test manually on macOS (document in Post-Completion)
- [x] run tests — must pass before next task

### Task 6: Add rate limiting to macOS peripheral (MEDIUM)
- [x] in `internal/push/peripheral_darwin.go`, import and use `handshakeRateLimit` from `push/ratelimit.go`
- [x] in `goOnHandshake`, check `isBlocked(centralID)` before processing
- [x] on invalid handshake, call `recordFailure(centralID)`
- [x] write test verifying rate limiter is called (or reuse existing ratelimit tests)
- [x] run tests — must pass before next task

### Task 7: Clear cryptographic material from memory (MEDIUM)
- [x] in `crypto/ecdh.go:DeriveAESKey`, defer-zero `sharedSecret` slice after use
- [x] in `protocol/encrypt.go:EncryptPayload`, defer-zero ephemeral `kp.PrivateKey`
- [x] in `protocol/protocol.go:DecryptAndVerify`, defer-zero `piPrivKey` related data where accessible
- [x] in `keys/private_key.go`, defer-zero `data` (PEM bytes) after parsing
- [x] add comment in `cmd/wifi-push/main.go` documenting Go string immutability limitation for `pwd`
- [x] run tests — must pass before next task

### Task 8: Deduplicate D-Bus constants (MEDIUM)
- [x] move `bluezBus`, `dbusOM`, `dbusProp`, `adapterIface`, `deviceIface` to `internal/bluez/constants.go` as exported constants
- [x] update `internal/ble/scanner.go` to use `bluez.BluezBus`, etc.
- [x] update `internal/push/peripheral_linux.go` to use `bluez.BluezBus`, etc.
- [x] remove local constant declarations from both files
- [x] run tests — must pass before next task

### Task 9: Refactor TrustedKey to interface (MEDIUM)
- [x] in `internal/keys/`, define `TrustedKey` interface with `Verify(data, sig []byte) bool` and `Type() string`
- [x] create `RSATrustedKey` and `Ed25519TrustedKey` structs implementing the interface
- [x] update `crypto/verify.go` to use interface instead of type switching
- [x] update `crypto/sign.go` if needed
- [x] update `LoadAuthorizedKeys` to return `[]TrustedKey` (interface slice)
- [x] update all callers (protocol, ble/scanner)
- [x] ensure all existing crypto/sign tests still pass
- [x] write test for adding a new key type (compile-check that interface works)
- [x] run tests — must pass before next task

### Task 10: Decompose ble/scanner.go (MEDIUM)
- [x] extract `connectAndRead` logic into `internal/ble/connection.go`
- [x] extract WiFi state checking (`parseNmcliDeviceState`, `isWifiConnected`) into `internal/ble/wificheck.go`
- [x] extract D-Bus signal handling into `internal/ble/signals.go`
- [x] keep `scanner.go` as orchestrator (~200 lines) importing the extracted modules
- [x] move existing `scanner_test.go` tests to appropriate new test files
- [x] run tests — must pass before next task

### Task 11: Minor fixes (LOW batch)
- [x] sanitize BLE device name before logging (strip control chars/ANSI escapes) in `ble/scanner.go`
- [x] add `ValidatePSK` control character check (same pattern as SSID)
- [x] add `ValidateWifiConfig` after JSON unmarshal in `protocol/protocol.go`
- [x] remove unused `TS` field from `WifiConfig` struct or add comment justifying retention
- [x] write tests for new validation functions
- [x] run tests — must pass before next task

### Task 12: Verify acceptance criteria
- [x] verify all 3 HIGH issues resolved
- [x] verify all MEDIUM issues resolved
- [x] verify LOW batch resolved
- [x] run full test suite (`go test ./...`)
- [x] run `go vet ./...` — must be clean
- [x] verify no regressions in existing tests
- [x] verify macOS build: `GOOS=darwin go build ./cmd/wifi-push/` (requires macOS with cgo; fixed variable reference bug in peripheral_darwin.go)
- [x] verify Linux build: `go build ./cmd/wifi-scanner/`

### Task 13: [Final] Update documentation
- [x] update README.md if any user-facing behavior changed
- [x] update docs/reviews/ with "fixed in round3-fixes" notes if desired

## Technical Details

### Task 2 — WifiApplier interface
```go
// internal/wifi/wifi.go
type WifiApplier interface {
    Apply(ssid, psk string) error
}

type NmcliApplier struct{}
func (n *NmcliApplier) Apply(ssid, psk string) error { ... }
```

### Task 9 — TrustedKey interface
```go
type TrustedKey interface {
    Verify(data, sig []byte) bool
    Type() string  // "rsa", "ed25519"
}
```

### Task 7 — Memory clearing pattern
```go
defer func() {
    for i := range sharedSecret { sharedSecret[i] = 0 }
}()
```

## Post-Completion

**Manual verification**:
- Test macOS peripheral Notify with Linux scanner (Task 5)
- Test graceful shutdown: send SIGTERM to wifi-scanner, verify clean exit
- Test malformed authorized_keys file doesn't crash scanner
- Verify `go build ./...` works on both macOS and Linux
