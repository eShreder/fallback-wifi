package wifi

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// mockApplier is a test double for WifiApplier.
type mockApplier struct {
	appliedSSID string
	appliedPSK  string
	err         error
}

func (m *mockApplier) Apply(_ context.Context, ssid, psk string) error {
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
	err := m.Apply(context.Background(), "TestNet", "password123")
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
	err := m.Apply(context.Background(), "TestNet", "password123")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if err.Error() != "connection failed" {
		t.Errorf("expected 'connection failed', got %q", err.Error())
	}
}

func TestNmcliApplierValidation(t *testing.T) {
	n := &NmcliApplier{}
	ctx := context.Background()

	// Empty SSID should fail validation before hitting nmcli.
	err := n.Apply(ctx, "", "validpsk123")
	if err == nil {
		t.Fatal("expected error for empty SSID, got nil")
	}
	if !strings.Contains(err.Error(), "SSID") {
		t.Errorf("expected SSID validation error, got: %v", err)
	}

	// Empty PSK should fail validation.
	err = n.Apply(ctx, "ValidSSID", "")
	if err == nil {
		t.Fatal("expected error for empty PSK, got nil")
	}
	if !strings.Contains(err.Error(), "PSK") {
		t.Errorf("expected PSK validation error, got: %v", err)
	}

	// PSK too short (less than 8 chars) should fail validation.
	err = n.Apply(ctx, "ValidSSID", "short")
	if err == nil {
		t.Fatal("expected error for short PSK, got nil")
	}
}
