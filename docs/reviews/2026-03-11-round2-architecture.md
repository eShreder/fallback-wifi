# Architecture Review — Round 2

**Date**: 2026-03-11
**Reviewer**: Architect Agent
**Scope**: Structure, design patterns, scalability, maintainability, coupling, SRP

---

## 1. Project Structure — GOOD

```
cmd/
├── wifi-push/main.go       (Mac/Linux CLI for broadcasting)
└── wifi-scanner/main.go    (Pi CLI for receiving)
internal/
├── ble/                    (BLE scanning and connection)
├── crypto/                 (ECDH, AES-GCM, signatures)
├── config/                 (constants and validation)
├── keys/                   (SSH key loading)
├── protocol/               (payload encrypt/decrypt)
├── push/                   (BLE peripheral Mac/Linux)
└── wifi/                   (WiFi via nmcli)
```

Clean separation of concerns. Cross-platform via build tags (darwin, linux).

---

## 2. Design Patterns — GOOD

1. **Strategy Pattern** — `EncryptFunc` in `push/push.go` allows different encryption implementations
2. **Factory Pattern** — `NewScanner()` centralizes BLE scanner initialization
3. **Repository Pattern** — `LoadPrivateKey()`, `LoadAuthorizedKeys()` encapsulate filesystem
4. **Build Tags** — `//go:build darwin` / `//go:build linux` for platform separation

---

## 3. Dependencies — MINIMAL

```
github.com/godbus/dbus/v5  v5.1.0    — BlueZ D-Bus (Linux, pure Go)
golang.org/x/crypto        v0.31.0   — Crypto (ECDH, HKDF)
golang.org/x/term          v0.27.0   — Terminal password input
```

### Issue: Module name mismatch — HIGH
`go.mod`: `github.com/fallback-wifi/wifi-scanner` — but project contains both wifi-scanner and wifi-push. Should be `github.com/fallback-wifi/fallback-wifi` or similar.

---

## 4. Scalability

### Strengths
- Goroutines used correctly for async BLE operations
- D-Bus signals via buffered channel (size 32)
- Rate limiting: 30s per device, 1h max age

### Issues

#### Single-threaded BLE processing — HIGH
**File**: `ble/scanner.go:297`

```go
if s.processing {
    s.mu.Unlock()
    return
}
```

Scanner can only handle **one device at a time**. Other devices rejected while processing.

#### Serial dispatch queue on macOS — MEDIUM
**File**: `peripheral_darwin.m:121`

`DISPATCH_QUEUE_SERIAL` — serves only one connection at a time. Acceptable for 2-3 devices.

---

## 5. Maintainability — VERY GOOD

### Strengths
- Detailed README (299 lines)
- Logging with prefixes `[BLE]`, `[WIFI]`, `[SCAN]`, `[VERIFY]`
- Error handling with `fmt.Fprintf(os.Stderr, ...)`
- 37 unit tests covering critical crypto functions
- Input validation for SSIDs and PSKs

### Issues

#### Hardcoded timing constants — MEDIUM
**File**: `wifi/nmcli.go:27-29`

`reapplyInterval = 60` hardcoded. Should be configurable.

#### Hardcoded USER in systemd — HIGH
**File**: `README.md:120-124`

User must manually replace `USER` in systemd unit file. Common misconfiguration source.

---

## 6. Coupling — LOW (good)

- `crypto/` fully independent
- `config/` depends on nothing
- `keys/` depends only on stdlib + x/crypto
- `protocol/` depends on `crypto/` and `keys/`
- `ble/` and `wifi/` don't know about each other... except:

### ble/ imports wifi/ — MEDIUM
**File**: `ble/scanner.go:399`

```go
wifi.ApplyWifi(cfg.SSID, cfg.PSK)
```

Scanner knows about WiFi, violating SRP. Should use callback:
```go
type Scanner struct {
    onConfigReceived func(*protocol.WifiConfig) error
}
```

### findAdapter() duplicated — MEDIUM
`push/peripheral_linux.go:197-212` and `ble/scanner.go:68-81` both have `findAdapter()`. Should be in shared `internal/bluez/` package.

---

## 7. Configuration Management

### Current state (good)
- CLI flags: `--ssid`, `--password`, `--key`, `--duration`, `--authorized-keys`, `--scan-interval`
- Environment variables: `WIFI_PUSH_PASSWORD`, `WIFI_PUSH_AUTHORIZED_KEYS`
- Defaults: duration=120s, scan-interval=10s

### Issues
- No config file support (YAML/TOML) — MEDIUM, low priority
- WiFi PSK stored in plaintext in NetworkManager connection file — MEDIUM, inherent NM limitation

---

## 8. Security Architecture

### Crypto chain — EXCELLENT
- X25519 ECDH for ephemeral shared secret
- AES-256-GCM authenticated encryption
- HKDF-SHA256 key derivation
- Encrypt-then-Sign with SSH keys (Ed25519/RSA)
- Forward secrecy via ephemeral keys per connection

### Issue: Timestamp check removed — MEDIUM
**File**: `protocol/protocol.go:82-84`

Comment claims ephemeral ECDH prevents replay. This is mostly correct, but `WifiConfig.TS` field is never used. Either remove the field or add clock-skew check.

---

## 9. Error Handling & Resilience

### Issue: nmcli partial failure — HIGH
**File**: `wifi/nmcli.go:119-139`

If `nmcli connection add` fails, connection may be partially created. No cleanup attempt on error. Can leave orphaned connections.

### Issue: No graceful shutdown — MEDIUM
Scanner's `Run()` is infinite loop. SIGTERM kills process without cleanup (D-Bus deregistration, BLE stop).

---

## Recommendations

### Phase 1 (Immediate)
1. Add `context.WithTimeout` to `connectAndRead()` (CRITICAL)
2. Fix race condition in scanner processing flag (HIGH)
3. Rename module in `go.mod` (HIGH)

### Phase 2 (Sprint)
4. Extract `findAdapter()` to shared package
5. Add callback interface for WiFi application (decouple ble/ from wifi/)
6. Add graceful shutdown with signal handling
7. Add nmcli error cleanup

### Phase 3 (Long-term)
8. Config file support
9. Concurrent BLE processing (multiple Pi)
10. Structured logging

**Overall Score**: 7/10 — Well-designed for its purpose, needs hardening before production.
