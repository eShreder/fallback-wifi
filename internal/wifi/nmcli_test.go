package wifi

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMaskSSID(t *testing.T) {
	tests := []struct {
		ssid string
		want string
	}{
		{"HomeNetwork", "Hom***"},
		{"AB", "***"},
		{"", "***"},
		{"ABCD", "ABC***"},
		// Multi-byte runes must not be split mid-sequence.
		{"Квартира", "Ква***"},
		{"ЖК", "***"},
	}
	for _, tt := range tests {
		got := MaskSSID(tt.ssid)
		if got != tt.want {
			t.Errorf("MaskSSID(%q) = %q, want %q", tt.ssid, got, tt.want)
		}
	}
}

func TestParseConnUUIDs(t *testing.T) {
	const u1 = "11111111-1111-1111-1111-111111111111"
	const u2 = "22222222-2222-2222-2222-222222222222"
	tests := []struct {
		name     string
		output   string
		connName string
		want     []string
	}{
		{"single match", "wifi-push-Net:" + u1 + "\nlo:" + u2, "wifi-push-Net", []string{u1}},
		{"duplicates", "wifi-push-Net:" + u1 + "\nwifi-push-Net:" + u2, "wifi-push-Net", []string{u1, u2}},
		{"no match", "other:" + u1, "wifi-push-Net", nil},
		{"escaped colon in name", `wifi-push-a\:b:` + u1, "wifi-push-a:b", []string{u1}},
		{"escaped backslash", `wifi-push-a\\b:` + u1, `wifi-push-a\b`, []string{u1}},
		{"garbage lines ignored", "no-separator\n\nwifi-push-Net:" + u1, "wifi-push-Net", []string{u1}},
		{"short uuid rejected", "wifi-push-Net:abc", "wifi-push-Net", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseConnUUIDs(tt.output, tt.connName)
			if len(got) != len(tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("got %v, want %v", got, tt.want)
				}
			}
		})
	}
}

func TestMaskNmcli(t *testing.T) {
	out := "Error: unknown connection 'wifi-push-HomeNetwork'. SSID HomeNetwork not found.\n"
	got := maskNmcli(out, "wifi-push-HomeNetwork", "HomeNetwork", "Hom***")
	if strings.Contains(got, "HomeNetwork") {
		t.Errorf("SSID leaked into masked output: %q", got)
	}
	if !strings.Contains(got, "wifi-push-Hom***") {
		t.Errorf("masked conn name missing: %q", got)
	}
}

func TestCredentialHash(t *testing.T) {
	if credentialHash("a", "b") == credentialHash("ab") {
		t.Error("separator must make (a,b) and (ab) distinct")
	}
	if credentialHash("net", "psk1") == credentialHash("net", "psk2") {
		t.Error("different PSKs must hash differently")
	}
	if credentialHash("net") != credentialHash("net") {
		t.Error("hash must be deterministic")
	}
}

// withTempRunDir redirects the stamp directory to a per-test temp dir.
func withTempRunDir(t *testing.T) string {
	t.Helper()
	old := runDir
	runDir = t.TempDir()
	t.Cleanup(func() { runDir = old })
	return runDir
}

func TestStampFreshClockGuard(t *testing.T) {
	dir := withTempRunDir(t)
	hash := credentialHash("net")

	writeStamp(lastAppliedFile, hash)
	if !stampFresh(lastAppliedFile, hash, reapplyInterval) {
		t.Fatal("fresh stamp not detected")
	}
	if stampFresh(lastAppliedFile, credentialHash("other"), reapplyInterval) {
		t.Error("stamp matched a different hash")
	}

	// Simulate the wall clock stepping backwards after the stamp was written
	// (stamp time now in the future): must be treated as stale, not fresh.
	future, _ := json.Marshal(stamp{Hash: hash, Time: float64(time.Now().Unix() + 3600)})
	if err := os.WriteFile(filepath.Join(dir, lastAppliedFile), future, 0600); err != nil {
		t.Fatal(err)
	}
	if stampFresh(lastAppliedFile, hash, reapplyInterval) {
		t.Error("future-dated stamp treated as fresh — clock-step guard missing")
	}

	// An expired stamp is stale.
	old, _ := json.Marshal(stamp{Hash: hash, Time: float64(time.Now().Unix() - 2*reapplyInterval)})
	if err := os.WriteFile(filepath.Join(dir, lastAppliedFile), old, 0600); err != nil {
		t.Fatal(err)
	}
	if stampFresh(lastAppliedFile, hash, reapplyInterval) {
		t.Error("expired stamp treated as fresh")
	}
}

func TestStampFileHoldsNoPlaintext(t *testing.T) {
	dir := withTempRunDir(t)
	markApplied("SuperSecretNet")
	data, err := os.ReadFile(filepath.Join(dir, lastAppliedFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "SuperSecretNet") {
		t.Errorf("plaintext SSID persisted to %s: %s", lastAppliedFile, data)
	}
	if !WasRecentlyApplied("SuperSecretNet") {
		t.Error("WasRecentlyApplied must match via hash")
	}
	if WasRecentlyApplied("OtherNet") {
		t.Error("WasRecentlyApplied matched wrong SSID")
	}
}

// --- Apply integration tests against a fake nmcli --------------------------

const fakeNmcli = `#!/bin/sh
STATE="$FAKE_NMCLI_STATE"
echo "$@" >> "$STATE/calls.log"
case "$*" in
  "-t -f NAME,UUID connection show")
    for f in "$STATE"/profiles/*; do
      [ -e "$f" ] || continue
      printf '%s:%s\n' "$(sed -n 1p "$f")" "$(basename "$f")"
    done
    exit 0;;
  "connection add type wifi con-name "*)
    if [ -n "$FAKE_ADD_EXIT" ]; then echo "Error: add refused."; exit "$FAKE_ADD_EXIT"; fi
    name=$6; ssid=$8
    n=$(ls "$STATE/profiles" 2>/dev/null | wc -l | tr -d ' ')
    uuid=$(printf '00000000-0000-0000-0000-%012d' "$n")
    printf '%s\n%s\n' "$name" "$ssid" > "$STATE/profiles/$uuid"
    echo "Connection '$name' ($uuid) successfully added."
    exit 0;;
  "-g 802-11-wireless.ssid connection show uuid "*)
    f="$STATE/profiles/$6"
    [ -e "$f" ] || { echo "Error: unknown connection."; exit 10; }
    sed -n 2p "$f"
    exit 0;;
  "connection delete uuid "*)
    f="$STATE/profiles/$4"
    [ -e "$f" ] || { echo "Error: unknown connection."; exit 10; }
    rm "$f"
    echo "deleted"
    exit 0;;
  "--wait 30 connection up uuid "*)
    [ -e "$STATE/profiles/$6" ] || { echo "Error: unknown connection."; exit 10; }
    if [ -n "$FAKE_UP_EXIT" ]; then echo "Error: Connection activation failed."; exit "$FAKE_UP_EXIT"; fi
    echo "Connection successfully activated."
    exit 0;;
  *)
    echo "fake nmcli: unhandled args: $*" >&2
    exit 2;;
esac
`

type fakeEnv struct {
	state string
}

func setupFakeNmcli(t *testing.T) *fakeEnv {
	t.Helper()
	withTempRunDir(t)

	bin := t.TempDir()
	state := t.TempDir()
	if err := os.MkdirAll(filepath.Join(state, "profiles"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "nmcli"), []byte(fakeNmcli), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_NMCLI_STATE", state)
	t.Setenv("FAKE_ADD_EXIT", "")
	t.Setenv("FAKE_UP_EXIT", "")
	return &fakeEnv{state: state}
}

func (f *fakeEnv) seedProfile(t *testing.T, uuid, name, ssid string) {
	t.Helper()
	content := name + "\n" + ssid + "\n"
	if err := os.WriteFile(filepath.Join(f.state, "profiles", uuid), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func (f *fakeEnv) profiles(t *testing.T) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(f.state, "profiles"))
	if err != nil {
		t.Fatal(err)
	}
	m := make(map[string]string)
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(f.state, "profiles", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.SplitN(string(data), "\n", 3)
		m[e.Name()] = lines[0] // uuid -> con-name
	}
	return m
}

func (f *fakeEnv) calls(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.state, "calls.log"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func TestApplySuccess(t *testing.T) {
	f := setupFakeNmcli(t)
	n := &NmcliApplier{}

	if err := n.Apply(context.Background(), "TestNet", "password123"); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	profs := f.profiles(t)
	if len(profs) != 1 {
		t.Fatalf("expected 1 profile, got %d: %v", len(profs), profs)
	}
	for _, name := range profs {
		if name != "wifi-push-TestNet" {
			t.Errorf("unexpected con-name %q", name)
		}
	}
	if !WasRecentlyApplied("TestNet") {
		t.Error("markApplied not recorded")
	}

	// Activation must have targeted the new profile by UUID.
	var upLine string
	for _, c := range f.calls(t) {
		if strings.Contains(c, "connection up") {
			upLine = c
		}
	}
	if !strings.Contains(upLine, "uuid 00000000-0000-0000-0000-000000000000") {
		t.Errorf("activation did not target new UUID: %q", upLine)
	}
}

func TestApplyReplacesStaleSameSSIDProfile(t *testing.T) {
	f := setupFakeNmcli(t)
	stale := "11111111-1111-1111-1111-111111111111"
	f.seedProfile(t, stale, "wifi-push-TestNet", "TestNet")

	n := &NmcliApplier{}
	if err := n.Apply(context.Background(), "TestNet", "newpassword"); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	profs := f.profiles(t)
	if _, ok := profs[stale]; ok {
		t.Error("stale profile with same SSID was not deleted")
	}
	if len(profs) != 1 {
		t.Fatalf("expected exactly the new profile, got %v", profs)
	}

	// Rollback safety: the stale delete must come only after a successful
	// activation, so a bad push can never cost the last working profile.
	calls := f.calls(t)
	upIdx, delIdx := -1, -1
	for i, c := range calls {
		if strings.Contains(c, "connection up") && upIdx == -1 {
			upIdx = i
		}
		if strings.HasPrefix(c, "connection delete uuid "+stale) {
			delIdx = i
		}
	}
	if upIdx == -1 || delIdx == -1 || delIdx < upIdx {
		t.Errorf("stale delete must follow activation: up=%d delete=%d calls=%v", upIdx, delIdx, calls)
	}
}

func TestApplyActivationFailureKeepsOldProfile(t *testing.T) {
	f := setupFakeNmcli(t)
	old := "11111111-1111-1111-1111-111111111111"
	f.seedProfile(t, old, "wifi-push-TestNet", "TestNet")
	t.Setenv("FAKE_UP_EXIT", "4")

	n := &NmcliApplier{}
	if err := n.Apply(context.Background(), "TestNet", "wrongpass1"); err == nil {
		t.Fatal("expected activation failure")
	}

	profs := f.profiles(t)
	if _, ok := profs[old]; !ok {
		t.Error("old working profile deleted on failed activation — device left without credentials")
	}
	if len(profs) != 1 {
		t.Errorf("failed new profile must be cleaned up, got: %v", profs)
	}
}

func TestApplyKeepsCollidingProfileForOtherSSID(t *testing.T) {
	f := setupFakeNmcli(t)
	// 'net|cat' sanitizes to the same con-name as 'net-cat' — a different
	// network that must never be deleted by a push for 'net-cat'.
	other := "22222222-2222-2222-2222-222222222222"
	f.seedProfile(t, other, "wifi-push-net-cat", "net|cat")

	n := &NmcliApplier{}
	if err := n.Apply(context.Background(), "net-cat", "password123"); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	if _, ok := f.profiles(t)[other]; !ok {
		t.Error("colliding profile for a different SSID was deleted")
	}
}

func TestApplyAddFailureKeepsOldProfile(t *testing.T) {
	f := setupFakeNmcli(t)
	old := "11111111-1111-1111-1111-111111111111"
	f.seedProfile(t, old, "wifi-push-TestNet", "TestNet")
	t.Setenv("FAKE_ADD_EXIT", "4")

	n := &NmcliApplier{}
	err := n.Apply(context.Background(), "TestNet", "password123")
	if err == nil {
		t.Fatal("expected add failure")
	}
	if !strings.Contains(err.Error(), "failed to add connection") {
		t.Errorf("unexpected error: %v", err)
	}
	if strings.Contains(err.Error(), "TestNet") {
		t.Errorf("raw SSID leaked into error: %v", err)
	}
	if _, ok := f.profiles(t)[old]; !ok {
		t.Error("old profile lost on failed add — device left without credentials")
	}
}

func TestApplyActivationFailureCleansUpAndBacksOff(t *testing.T) {
	f := setupFakeNmcli(t)
	t.Setenv("FAKE_UP_EXIT", "4")

	n := &NmcliApplier{}
	err := n.Apply(context.Background(), "TestNet", "wrongpass1")
	if err == nil {
		t.Fatal("expected activation failure")
	}
	if strings.Contains(err.Error(), "TestNet") {
		t.Errorf("raw SSID leaked into error: %v", err)
	}
	if len(f.profiles(t)) != 0 {
		t.Errorf("failed profile not cleaned up: %v", f.profiles(t))
	}

	// Same credentials again: must back off before touching nmcli.
	callsBefore := len(f.calls(t))
	err = n.Apply(context.Background(), "TestNet", "wrongpass1")
	if err == nil || !strings.Contains(err.Error(), "backing off") {
		t.Fatalf("expected backoff error, got: %v", err)
	}
	if len(f.calls(t)) != callsBefore {
		t.Error("backoff still invoked nmcli")
	}

	// Corrected PSK for the same SSID: must be retried immediately.
	t.Setenv("FAKE_UP_EXIT", "")
	if err := n.Apply(context.Background(), "TestNet", "rightpass1"); err != nil {
		t.Fatalf("corrected credentials must not be blocked by backoff: %v", err)
	}
}
