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

## Remaining & New Issues

| # | Severity | Issue | File | Line |
|---|----------|-------|------|------|
| 1 | **CRITICAL** | Command injection: SSID metacharacters (`"';`) pass validation, used in nmcli `con-name` | `wifi/nmcli.go` | 98 |
| 2 | **CRITICAL** | Unbounded BLE payload — no size limit before processing | `ble/scanner.go` | 369 |
| 3 | **CRITICAL** | Race condition handshake/payload: `time.Sleep(200ms)` instead of sync | `ble/scanner.go` | 364 |
| 4 | **CRITICAL** | No context/timeout for `connectAndRead()` goroutine — can hang | `ble/scanner.go` | 299 |
| 5 | **HIGH** | No timeout for `exec.Command` (nmcli, isWifiConnected) | `wifi/nmcli.go`, `ble/scanner.go` | 482 |
| 6 | **HIGH** | PSK string immutability — clearing `pwdBytes` doesn't clear `pwd` string | `cmd/wifi-push/main.go` | 57 |
| 7 | **HIGH** | No rate limiting on invalid handshakes — DoS via flood | `push/peripheral_linux.go` | 121 |
| 8 | **HIGH** | `isWifiConnected()` parsing too loose (`wl` prefix match) | `ble/scanner.go` | 489 |
| 9 | **HIGH** | Test coverage ~35%: ble/, wifi/, keys/, push/ at 0% | — | — |
| 10 | **MEDIUM** | Magic numbers in `encrypt.go` (32, 12, 44) not replaced with constants | `protocol/encrypt.go` | 55 |
| 11 | **MEDIUM** | No graceful shutdown (signal handling) | `ble/scanner.go` | — |
| 12 | **MEDIUM** | Darwin: global state + sync.Map without TTL cleanup | `push/peripheral_darwin.go` | 24 |
| 13 | **MEDIUM** | `findAdapter()` duplicated in ble/ and push/ | scanner.go, peripheral_linux.go | — |
| 14 | **MEDIUM** | No structured logging (severity levels) | all files | — |

---

## Reviewer Scores

| Reviewer | Score | Key Takeaway |
|----------|-------|--------------|
| QA Tester | 30-40% coverage | 5 CRITICAL, ble/wifi/push untested |
| Architect | 7/10 | Good structure, SRP violated in scanner, no graceful shutdown |
| Security | **UNSAFE FOR PROD** | 3 CRITICAL (injection, DoS, race), crypto 5/5 |
| Senior Dev | 7/10 | Good code, magic numbers remain, missing error logging, no timeouts |

---

## Priority Fixes

### Phase 1 — Immediate (before any deployment)
1. Sanitize SSID for nmcli `con-name` (CRITICAL #1)
2. Add payload size limit 16KB (CRITICAL #2)
3. Replace `time.Sleep(200ms)` with signal-based sync (CRITICAL #3)
4. Add `context.WithTimeout` to `connectAndRead()` (CRITICAL #4)

### Phase 2 — Sprint
5. Add `exec.CommandContext` with timeouts for all nmcli calls
6. Fix `isWifiConnected()` parsing (split by `:`)
7. Add rate limiting for invalid handshakes
8. Replace magic numbers in encrypt.go

### Phase 3 — Hardening
9. Add graceful shutdown (SIGTERM/SIGINT handling)
10. Darwin sync.Map TTL cleanup
11. Extract shared `findAdapter()` to common package
12. Increase test coverage (ble mock, nmcli mock)
