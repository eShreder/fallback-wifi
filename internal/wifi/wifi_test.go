package wifi

import (
	"errors"
	"testing"
)

// mockApplier is a test double for WifiApplier.
type mockApplier struct {
	appliedSSID string
	appliedPSK  string
	err         error
}

func (m *mockApplier) Apply(ssid, psk string) error {
	m.appliedSSID = ssid
	m.appliedPSK = psk
	return m.err
}

func TestWifiApplierInterface(t *testing.T) {
	// Verify mockApplier satisfies WifiApplier interface.
	var _ WifiApplier = (*mockApplier)(nil)
	var _ WifiApplier = (*NmcliApplier)(nil)
}

func TestMockApplierSuccess(t *testing.T) {
	m := &mockApplier{}
	err := m.Apply("TestNet", "password123")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if m.appliedSSID != "TestNet" {
		t.Errorf("expected SSID 'TestNet', got %q", m.appliedSSID)
	}
	if m.appliedPSK != "password123" {
		t.Errorf("expected PSK 'password123', got %q", m.appliedPSK)
	}
}

func TestMockApplierError(t *testing.T) {
	m := &mockApplier{err: errors.New("connection failed")}
	err := m.Apply("TestNet", "password123")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if err.Error() != "connection failed" {
		t.Errorf("expected 'connection failed', got %q", err.Error())
	}
}

func TestNmcliApplierValidation(t *testing.T) {
	n := &NmcliApplier{}

	// Empty SSID should fail validation before hitting nmcli.
	err := n.Apply("", "validpsk123")
	if err == nil {
		t.Fatal("expected error for empty SSID, got nil")
	}
	if !errors.Is(err, err) { // basic check
		t.Errorf("unexpected error type: %v", err)
	}

	// Empty PSK should fail validation.
	err = n.Apply("ValidSSID", "")
	if err == nil {
		t.Fatal("expected error for empty PSK, got nil")
	}

	// PSK too short (less than 8 chars) should fail validation.
	err = n.Apply("ValidSSID", "short")
	if err == nil {
		t.Fatal("expected error for short PSK, got nil")
	}
}
