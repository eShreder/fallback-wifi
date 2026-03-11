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
- [ ] change `connectAndRead` to return `error` instead of bare `return`
- [ ] log + return wrapped errors at each failure point (use `fmt.Errorf("step: %w", err)`)
- [ ] in `checkDevice`, log returned error from `connectAndRead` goroutine
- [ ] change `startScan`/`stopDiscovery` to return errors and handle in caller
- [ ] run tests — must pass before next task

### Task 5: Add Notify support to macOS peripheral (MEDIUM)
- [ ] in `internal/push/peripheral_darwin.m`, add `CBCharacteristicPropertyNotify` to payload characteristic
- [ ] after payload is written to store, call `updateValue:forCharacteristic:onSubscribedCentrals:`
- [ ] test manually on macOS (document in Post-Completion)
- [ ] run tests — must pass before next task

### Task 6: Add rate limiting to macOS peripheral (MEDIUM)
- [ ] in `internal/push/peripheral_darwin.go`, import and use `handshakeRateLimit` from `push/ratelimit.go`
- [ ] in `goOnHandshake`, check `isBlocked(centralID)` before processing
- [ ] on invalid handshake, call `recordFailure(centralID)`
- [ ] write test verifying rate limiter is called (or reuse existing ratelimit tests)
- [ ] run tests — must pass before next task

### Task 7: Clear cryptographic material from memory (MEDIUM)
- [ ] in `crypto/ecdh.go:DeriveAESKey`, defer-zero `sharedSecret` slice after use
- [ ] in `protocol/encrypt.go:EncryptPayload`, defer-zero ephemeral `kp.PrivateKey`
- [ ] in `protocol/protocol.go:DecryptAndVerify`, defer-zero `piPrivKey` related data where accessible
- [ ] in `keys/private_key.go`, defer-zero `data` (PEM bytes) after parsing
- [ ] add comment in `cmd/wifi-push/main.go` documenting Go string immutability limitation for `pwd`
- [ ] run tests — must pass before next task

### Task 8: Deduplicate D-Bus constants (MEDIUM)
- [ ] move `bluezBus`, `dbusOM`, `dbusProp`, `adapterIface`, `deviceIface` to `internal/bluez/constants.go` as exported constants
- [ ] update `internal/ble/scanner.go` to use `bluez.BluezBus`, etc.
- [ ] update `internal/push/peripheral_linux.go` to use `bluez.BluezBus`, etc.
- [ ] remove local constant declarations from both files
- [ ] run tests — must pass before next task

### Task 9: Refactor TrustedKey to interface (MEDIUM)
- [ ] in `internal/keys/`, define `TrustedKey` interface with `Verify(data, sig []byte) bool` and `Type() string`
- [ ] create `RSATrustedKey` and `Ed25519TrustedKey` structs implementing the interface
- [ ] update `crypto/verify.go` to use interface instead of type switching
- [ ] update `crypto/sign.go` if needed
- [ ] update `LoadAuthorizedKeys` to return `[]TrustedKey` (interface slice)
- [ ] update all callers (protocol, ble/scanner)
- [ ] ensure all existing crypto/sign tests still pass
- [ ] write test for adding a new key type (compile-check that interface works)
- [ ] run tests — must pass before next task

### Task 10: Decompose ble/scanner.go (MEDIUM)
- [ ] extract `connectAndRead` logic into `internal/ble/connection.go`
- [ ] extract WiFi state checking (`parseNmcliDeviceState`, `isWifiConnected`) into `internal/ble/wificheck.go`
- [ ] extract D-Bus signal handling into `internal/ble/signals.go`
- [ ] keep `scanner.go` as orchestrator (~200 lines) importing the extracted modules
- [ ] move existing `scanner_test.go` tests to appropriate new test files
- [ ] run tests — must pass before next task

### Task 11: Minor fixes (LOW batch)
- [ ] sanitize BLE device name before logging (strip control chars/ANSI escapes) in `ble/scanner.go`
- [ ] add `ValidatePSK` control character check (same pattern as SSID)
- [ ] add `ValidateWifiConfig` after JSON unmarshal in `protocol/protocol.go`
- [ ] remove unused `TS` field from `WifiConfig` struct or add comment justifying retention
- [ ] write tests for new validation functions
- [ ] run tests — must pass before next task

### Task 12: Verify acceptance criteria
- [ ] verify all 3 HIGH issues resolved
- [ ] verify all MEDIUM issues resolved
- [ ] verify LOW batch resolved
- [ ] run full test suite (`go test ./...`)
- [ ] run `go vet ./...` — must be clean
- [ ] verify no regressions in existing tests
- [ ] verify macOS build: `GOOS=darwin go build ./cmd/wifi-push/`
- [ ] verify Linux build: `go build ./cmd/wifi-scanner/`

### Task 13: [Final] Update documentation
- [ ] update README.md if any user-facing behavior changed
- [ ] update docs/reviews/ with "fixed in round3-fixes" notes if desired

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
