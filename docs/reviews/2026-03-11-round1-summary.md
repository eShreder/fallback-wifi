# Code Review Round 1 — Summary

**Date**: 2026-03-11
**Project**: fallback-wifi (Go, BLE WiFi credential push)
**Reviewers**: QA Tester, Architect, Security Engineer, Senior Developer

---

## Issues Found: 21

### CRITICAL (3)
1. **Race condition in payloadStore** — `peripheral_linux.go`: no mutex protecting `data []byte` field (concurrent BLE read/write)
2. **Panic on type assertion** — `peripheral_darwin.go`: `v.([]byte)` without `ok` check → crash on unexpected type
3. **Zero test coverage** — no tests in entire project

### HIGH (8)
4. SSID not validated (length, control chars)
5. PSK not validated (WPA2 requires 8-63 chars)
6. Duration not validated in wifi-push (could be 0 or negative)
7. scan-interval not validated in wifi-scanner
8. D-Bus signal channel leak (no `defer RemoveSignal`)
9. deviceSeen map grows unbounded (no cleanup)
10. `os.Rename` error ignored in nmcli.go
11. `json.Marshal` error ignored in nmcli.go

### MEDIUM (7)
12. UUID strings duplicated across ble/ and push/ packages
13. Magic numbers throughout protocol code (32, 12, 2, etc.)
14. Polkit rule too broad (`indexOf("org.freedesktop.NetworkManager") === 0`)
15. No signature size validation (could allocate huge buffer)
16. Per-key log spam in authorized_keys parsing
17. StopDiscovery error not checked
18. nmcli reload error not checked

### LOW (3)
19. SSH key file permissions not checked (warn if not 0600)
20. Password not cleared from memory after use
21. `append()` used instead of `copy()` for signedData assembly (minor perf)

---

## All Issues Fixed

All 21 issues were addressed in a single session:

- **config/** package created: shared constants, SSID/PSK validation
- **37 unit tests** added: crypto (10), sign (6), protocol (7), validate (14)
- **Mutex** added to payloadStore
- **Safe type assertion** in Darwin peripheral
- **defer RemoveSignal** for D-Bus signal cleanup
- **deviceSeen cleanup** ticker (10min interval, 1h max age)
- **Error handling** fixed for os.Rename, json.Marshal, nmcli reload/delete
- **Polkit** narrowed to 3 specific NetworkManager actions
- **MaxSignatureSize** validation added (1024 bytes)
- **SSH key permission** warning added
- **Password memory clearing** added

All 37 tests pass. `go vet ./...` clean. All packages compile.
