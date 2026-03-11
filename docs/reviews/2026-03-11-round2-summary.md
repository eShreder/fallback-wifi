# Code Review Round 2 — Consolidated Summary

**Date**: 2026-03-11
**Project**: fallback-wifi (Go, BLE WiFi credential push)
**Reviewers**: QA Tester, Architect, Security Engineer, Senior Developer

---

## Fixed from Round 1 (11/21)

- Race condition in payloadStore (added mutex)
- Panic in Darwin type assertion (safe check with `ok`)
- 37 unit tests added (crypto, protocol, config)
- SSID/PSK input validation (`config/validate.go`)
- D-Bus signal leak fixed (`defer RemoveSignal`)
- deviceSeen map cleanup (ticker + TTL)
- Magic numbers replaced with `config` constants
- UUID deduplication (`config/constants.go`)
- os.Rename / json.Marshal error handling
- Polkit rule narrowed to 3 specific actions
- SSH key file permission warning

---

## Fixed from Round 2 (9/14)

| # | Severity | Issue | Status |
|---|----------|-------|--------|
| 1 | **CRITICAL** | Command injection: SSID metacharacters in nmcli `con-name` | ✅ Fixed — `SanitizeConnName()` strips shell metacharacters |
| 2 | **CRITICAL** | Unbounded BLE payload — no size limit | ✅ Fixed — 16KB `MaxPayloadSize` limit enforced |
| 3 | **CRITICAL** | Race condition: `time.Sleep(200ms)` instead of sync | ✅ Fixed — replaced with D-Bus PropertiesChanged notification |
| 4 | **CRITICAL** | No context/timeout for `connectAndRead()` | ✅ Fixed — 30s `context.WithTimeout` added |
| 5 | **HIGH** | No timeout for `exec.Command` calls | ✅ Fixed — `exec.CommandContext` with 15s/10s timeouts |
| 7 | **HIGH** | No rate limiting on invalid handshakes | ✅ Fixed — per-device rate limiter (5 failures/60s blocks) |
| 8 | **HIGH** | `isWifiConnected()` parsing too loose | ✅ Fixed — exact split-based parsing via `parseNmcliDeviceState()` |
| 10 | **MEDIUM** | Magic numbers in `encrypt.go` | ✅ Fixed — uses `config.X25519KeySize`, `config.GCMNonceSize` |
| 13 | **MEDIUM** | `findAdapter()` duplicated in ble/ and push/ | ✅ Fixed — extracted to `internal/bluez/adapter.go` |

## Remaining Issues (5/14)

| # | Severity | Issue | File | Notes |
|---|----------|-------|------|-------|
| 6 | **HIGH** | PSK string immutability — clearing `pwdBytes` doesn't clear `pwd` string | `cmd/wifi-push/main.go` | Go limitation — strings are immutable; low practical risk |
| 9 | **HIGH** | Test coverage ~35%: ble/, wifi/, keys/, push/ at 0% | — | Improved to 42 tests; BLE/D-Bus code hard to unit test |
| 11 | **MEDIUM** | No graceful shutdown (signal handling) | `ble/scanner.go` | Future hardening |
| 12 | **MEDIUM** | Darwin: global state + sync.Map without TTL cleanup | `push/peripheral_darwin.go` | Future hardening |
| 14 | **MEDIUM** | No structured logging (severity levels) | all files | Future hardening |

---

## Reviewer Scores (at time of review)

| Reviewer | Score | Key Takeaway |
|----------|-------|--------------|
| QA Tester | 30-40% coverage | 5 CRITICAL, ble/wifi/push untested |
| Architect | 7/10 | Good structure, SRP violated in scanner, no graceful shutdown |
| Security | **UNSAFE FOR PROD** | 3 CRITICAL (injection, DoS, race), crypto 5/5 |
| Senior Dev | 7/10 | Good code, magic numbers remain, missing error logging, no timeouts |

**Post-fix status**: All 4 CRITICAL and 3/4 HIGH security issues resolved. 42 tests passing, `go vet` clean. All Phase 1 and Phase 2 fixes complete.

---

## Priority Fixes

### Phase 1 — Immediate (before any deployment) ✅ COMPLETE
1. ~~Sanitize SSID for nmcli `con-name` (CRITICAL #1)~~ ✅
2. ~~Add payload size limit 16KB (CRITICAL #2)~~ ✅
3. ~~Replace `time.Sleep(200ms)` with signal-based sync (CRITICAL #3)~~ ✅
4. ~~Add `context.WithTimeout` to `connectAndRead()` (CRITICAL #4)~~ ✅

### Phase 2 — Sprint ✅ COMPLETE
5. ~~Add `exec.CommandContext` with timeouts for all nmcli calls~~ ✅
6. ~~Fix `isWifiConnected()` parsing (split by `:`)~~ ✅
7. ~~Add rate limiting for invalid handshakes~~ ✅
8. ~~Replace magic numbers in encrypt.go~~ ✅

### Phase 3 — Hardening (partial)
9. Add graceful shutdown (SIGTERM/SIGINT handling) — deferred
10. Darwin sync.Map TTL cleanup — deferred
11. ~~Extract shared `findAdapter()` to common package~~ ✅
12. Increase test coverage (ble mock, nmcli mock) — partially done (42 tests)
