# Senior Developer Review — Round 2

**Date**: 2026-03-11
**Reviewer**: Senior Developer Agent
**Scope**: Code quality, correctness, performance, DRY, error handling, best practices

---

## 1. Code Quality

### Positives
- Clear package organization (crypto, keys, protocol, push, ble, wifi)
- Meaningful function/variable names (`DeriveAESKey`, `DecryptAndVerify`)
- Functions documented with comments explaining payload format and security

### Issues

#### Magic numbers in encrypt.go — MEDIUM
**File**: `protocol/encrypt.go:55-58`

```go
signedData := make([]byte, 32+12+len(ciphertext))
copy(signedData[:32], kp.PublicKey[:])
copy(signedData[32:44], nonce)
copy(signedData[44:], ciphertext)
```

Should use `config.X25519KeySize` and `config.GCMNonceSize` (already done in `DecryptAndVerify`, but not here).

#### Unnecessary copy for public key — LOW
**File**: `ble/scanner.go:351-356`

```go
pubBytes := make([]byte, 32)
copy(pubBytes, kp.PublicKey[:])
```

Could simply use `kp.PublicKey[:]`. Also uses magic number 32 instead of `config.X25519KeySize`.

---

## 2. Logical Correctness

#### nmcli exit code 10 assumption — MEDIUM
**File**: `wifi/nmcli.go:39-40`

```go
if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() != 10 {
```

Exit code 10 meaning may vary between nmcli versions. Should log actual exit code or check error string instead.

#### StartDiscovery code duplication — LOW
**File**: `ble/scanner.go:174-180`

Both `InProgress` and success branches set `s.discovering = true` under lock. Can be refactored to reduce duplication.

#### Unused TS field — MEDIUM
**File**: `protocol/protocol.go:17, 82-84`

`WifiConfig.TS` is populated but never checked. Either remove the field or add clock-skew validation.

---

## 3. Performance

#### Map deletion during iteration — OK
**File**: `ble/scanner.go:141-150`

Deleting from map during range iteration is safe in Go. No issue, despite some guides suggesting otherwise.

#### Unnecessary strings.ToLower — LOW
**File**: `ble/scanner.go:453-470`

`strings.ToLower(uuid)` called on UUIDs that are already lowercase in `config`. Not a bug, just unnecessary.

---

## 4. DRY Violations

#### findAdapter() duplicated — MEDIUM
`push/peripheral_linux.go:197-212` and `ble/scanner.go:68-81` both implement `findAdapter()`.

**Fix**: Extract to `internal/bluez/adapter.go`.

#### D-Bus interface strings — LOW
`bluezBus`, `adapterIface`, `gattChrcIface` etc. defined separately in multiple files. Could be in shared constants.

---

## 5. Error Handling

#### Silent error in PropertiesChanged — HIGH
**File**: `ble/scanner.go:230-235`

```go
props, err := s.getDeviceProperties(path)
if err != nil {
    return  // silently ignored
}
```

Should log the error for debugging.

#### Insufficient error context in wifi-scanner — MEDIUM
**File**: `cmd/wifi-scanner/main.go:45-48`

```go
fmt.Fprintln(os.Stderr, "No valid public keys found in authorized_keys")
```

Should include the file path that was checked.

---

## 6. Types & Interfaces

#### TrustedKey as struct vs interface — LOW
**File**: `keys/authorized_keys.go:14-24`

`TrustedKey` struct can hold both RSA and Ed25519 simultaneously. An interface would be cleaner, but current implementation works and is simpler.

---

## 7. Best Practices

#### exec.Command without context — MEDIUM
**Files**: `ble/scanner.go:482`, `wifi/nmcli.go:101,119,130`

All `exec.Command` calls should use `exec.CommandContext` with timeout.

#### isWifiConnected() parsing — HIGH
**File**: `ble/scanner.go:489`

```go
if strings.Contains(line, ":connected") && (strings.HasPrefix(line, "wl") || strings.HasPrefix(line, "wlan")) {
```

Should split by `:` and check second part exactly equals `"connected"`:
```go
parts := strings.SplitN(line, ":", 2)
if len(parts) == 2 && parts[1] == "connected" && (strings.HasPrefix(parts[0], "wl")) {
```

---

## 8. Specific Bugs

### PSK string not clearable — HIGH
**File**: `cmd/wifi-push/main.go:57-61`

```go
pwd = string(pwdBytes)
for i := range pwdBytes { pwdBytes[i] = 0 }
```

String `pwd` is an immutable copy — clearing `pwdBytes` doesn't clear the password from memory. Acceptable for short-lived CLI process.

### isWifiConnected false positive — MEDIUM
**File**: `ble/scanner.go:489`

`wlan-mon0:connected` would match (monitor interface). Use stricter parsing.

---

## 9. Documentation

### Good
- Functions have comments
- Payload format documented in protocol.go and constants.go
- Security explained in README

### Missing
- `WriteValue` in peripheral_linux.go:121 undocumented
- 30s cooldown rationale not explained in code
- No API/protocol spec document

---

## Summary

| Severity | Count |
|----------|-------|
| CRITICAL | 2 (PSK in memory, WiFi detection) |
| HIGH | 3 (error handling, code duplication, exit codes) |
| MEDIUM | 8 (magic numbers, constants, timeouts, logging) |
| LOW | 2 (optimization, style) |

**Overall impression**: Well-organized code that does its job. Main issues: security of passwords in memory (acceptable for CLI), missing error logging, no timeouts for system commands, remaining magic numbers.

**Score**: 7/10
