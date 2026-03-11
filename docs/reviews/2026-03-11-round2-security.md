# Security Review — Round 2

**Date**: 2026-03-11
**Reviewer**: Security Engineer Agent
**Scope**: Cryptography, injection, memory safety, DoS, authentication

---

## Summary

Modern cryptography (X25519, AES-256-GCM, Ed25519/RSA) is well implemented. However, **3 CRITICAL vulnerabilities** prevent production use.

---

## CRITICAL Vulnerabilities

### 1. Command Injection via nmcli con-name
**File**: `wifi/nmcli.go:98, 114-116`

```go
connName := "wifi-push-" + ssid
args := []string{
    "connection", "add",
    "con-name", connName,
    "ssid", ssid,
    ...
}
exec.Command("nmcli", args...).CombinedOutput()
```

**Problem**: SSID passes `config.ValidateSSID()` which only blocks control characters (< 32, 127). Characters like `"`, `'`, `;`, `$`, `` ` `` are allowed.

**Attack vector**: SSID = `MyNet"; echo "pwned` — while `exec.Command` uses parameterized calls (safer than shell), nmcli itself may interpret special sequences in `con-name`.

**Fix**: Sanitize connName — use hash or strip unsafe characters:
```go
connName := fmt.Sprintf("wifi-push-%x", sha256.Sum256([]byte(ssid)))[:24]
```

Or add unsafe char validation to `ValidateSSID()`.

### 2. Unbounded BLE Payload — Memory DoS
**File**: `ble/scanner.go:369`

```go
var raw []byte
payloadChrc.Call(gattChrcIface+".ReadValue", 0, ...).Store(&raw)
```

**Problem**: No size limit on payload read. Malicious device could send 100MB payload, causing OOM on Pi Zero (512MB RAM).

**Fix**:
```go
if len(raw) > 16*1024 {
    fmt.Printf("[BLE] Payload too large: %dB\n", len(raw))
    return
}
```

### 3. Race Condition in Handshake/Payload Flow
**File**: `ble/scanner.go:364`

```go
time.Sleep(payloadComputeWait)  // 200ms fixed delay
```

**Problem**: Fixed 200ms delay between handshake write and payload read. If Mac is slow (BLE congestion, CPU load), payload may not be ready. If Mac is fast and Pi slow, a different device could read the payload.

**Fix**: Use D-Bus `PropertiesChanged` signal or BLE notifications to detect payload readiness.

---

## HIGH Vulnerabilities

### 4. No Timeout for exec.Command
**Files**: `wifi/nmcli.go:101,119,130`, `ble/scanner.go:482`

All `exec.Command("nmcli", ...)` calls have no timeout. If nmcli hangs (D-Bus lock, NetworkManager crash), the process hangs forever.

**Fix**: Use `exec.CommandContext(ctx, ...)` with 10-30s timeout.

### 5. PSK String Immutability
**File**: `cmd/wifi-push/main.go:57-61`

```go
pwd = string(pwdBytes)
for i := range pwdBytes { pwdBytes[i] = 0 }  // clears bytes, not string
```

Go strings are immutable copies. `pwd` retains the password in memory. Acceptable for short-lived CLI, but not ideal.

### 6. No Rate Limiting on Invalid Handshakes
**File**: `push/peripheral_linux.go:121-137`

Invalid handshakes (wrong size) are rejected with error, but no per-device counter. Attacker can flood with invalid handshakes, filling logs and consuming CPU.

**Fix**: Add failed attempt counter per BLE central, block after N failures within T seconds.

### 7. SSID Validation Too Lenient
**File**: `config/validate.go:6-18`

Allows `"`, `'`, `;`, `\`, `` ` ``, `$`, `|`, `&` in SSID. While technically valid in 802.11, these are dangerous for command construction.

**Fix**: Add allowlist or blocklist for shell-unsafe characters.

### 8. WiFi PSK Stored in Plaintext
**File**: `wifi/nmcli.go:110-122`

NetworkManager stores PSK in plaintext in `/etc/NetworkManager/system-connections/`. This is inherent to NM, but should be documented as a known limitation.

---

## MEDIUM Vulnerabilities

### 9. HKDF without Salt
**File**: `crypto/ecdh.go:47`

```go
hkdf.New(sha256.New, sharedSecret, nil, []byte(config.HKDFInfo))
```

`salt=nil` is valid but suboptimal. Best practice: use random salt and transmit with payload.

### 10. Ephemeral Key Not Cleared from Memory
**File**: `ble/scanner.go:346-361`

`kp.PrivateKey` stays in memory until function returns. If process memory is dumped, ephemeral key is recoverable.

**Fix**: `defer func() { for i := range kp.PrivateKey { kp.PrivateKey[i] = 0 } }()`

### 11. No Revoked Key Support
**File**: `keys/authorized_keys.go`

All keys from authorized_keys are trusted. No mechanism to revoke individual keys without removing from file.

### 12. Darwin NSData Memory Safety
**File**: `push/peripheral_darwin.m:104`

```objc
request.value = [NSData dataWithBytesNoCopy:data length:outLen freeWhenDone:YES];
```

`C.CBytes()` + `freeWhenDone:YES` could cause double-free if NSData is released before use.

---

## LOW Vulnerabilities

### 13. Information Leak in Logs
**File**: `ble/scanner.go:294`

```go
fmt.Printf("[SCAN] Found wifi-push device: %s (%s)\n", name, path)
```

BLE device name (e.g., "John's Mac") logged to systemd journal.

### 14. Timing Attack on Signature Verification
**File**: `crypto/sign.go`

Verification iterates trusted keys, returning on first match. Timing difference could theoretically reveal which key matches. Not exploitable over BLE.

### 15. No Protocol Versioning
**File**: `config/constants.go:28`

`HKDFInfo = "wifi-push-v2"` — if changed, old Pi devices silently fail. No version negotiation in protocol.

---

## Positive Findings

1. **Crypto**: X25519 + AES-256-GCM + Ed25519/RSA — industry standard, correctly used
2. **Encrypt-then-Sign**: Correct order (sign covers ciphertext + nonce + ephemeral key)
3. **Forward secrecy**: Fresh ephemeral ECDH keypair per connection
4. **Input validation**: SSID/PSK checked for length and control characters
5. **Memory clearing**: Password bytes zeroed after use (though string copy remains)
6. **Mutex protection**: deviceSeen map and payloadStore properly locked
7. **No hardcoded secrets**: Keys loaded from filesystem
8. **Signature size limit**: MaxSignatureSize = 1024 prevents oversized signature DoS

---

## Verdict

**UNSAFE FOR PRODUCTION** in current state.

After fixing the 3 CRITICAL issues (command injection, payload size limit, handshake race) and HIGH issues (timeouts, SSID validation), the project would be acceptable for local use in trusted networks.

**Cryptography score**: 5/5
**Overall security score**: 3/5
