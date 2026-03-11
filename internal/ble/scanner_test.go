package ble

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// TestScannerRunContextCancellation verifies that Scanner.Run exits cleanly
// when the context is cancelled. This requires a D-Bus system bus, so the
// test is skipped in environments without one (CI, containers).
func TestScannerRunContextCancellation(t *testing.T) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		t.Skipf("skipping: no system D-Bus available: %v", err)
	}
	defer conn.Close()

	s := &Scanner{
		conn:        conn,
		adapterPath: "/org/bluez/hci0", // may not exist, but Run will still enter loop
		deviceSeen:  make(map[string]time.Time),
	}

	ctx, cancel := context.WithCancel(context.Background())

	var wg sync.WaitGroup
	var runErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		runErr = s.Run(ctx, 1*time.Second)
	}()

	// Give Run a moment to enter the select loop, then cancel
	time.Sleep(100 * time.Millisecond)
	cancel()

	// Run should return promptly after cancellation
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		// success
	case <-time.After(5 * time.Second):
		t.Fatal("Scanner.Run did not return after context cancellation")
	}

	if runErr != nil {
		t.Errorf("Scanner.Run returned error: %v, want nil", runErr)
	}
}

// TestStartScanReturnsErrorOnClosedConn verifies that startScan returns a
// wrapped error (not a panic) when the D-Bus connection is closed.
func TestStartScanReturnsErrorOnClosedConn(t *testing.T) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		t.Skipf("skipping: no system D-Bus available: %v", err)
	}
	conn.Close() // close immediately to provoke errors

	s := &Scanner{
		conn:        conn,
		adapterPath: "/org/bluez/hci0",
		deviceSeen:  make(map[string]time.Time),
	}

	err = s.startScan()
	if err == nil {
		t.Error("startScan() on closed connection should return error, got nil")
	}
}

// TestStopDiscoveryReturnsErrorOnClosedConn verifies that stopDiscovery returns
// a wrapped error when discovery was active and the D-Bus connection is closed.
func TestStopDiscoveryReturnsErrorOnClosedConn(t *testing.T) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		t.Skipf("skipping: no system D-Bus available: %v", err)
	}
	conn.Close()

	s := &Scanner{
		conn:        conn,
		adapterPath: "/org/bluez/hci0",
		discovering: true, // pretend we were discovering
		deviceSeen:  make(map[string]time.Time),
	}

	err = s.stopDiscovery()
	if err == nil {
		t.Error("stopDiscovery() on closed connection should return error, got nil")
	}
}

// TestStopDiscoveryNoopWhenNotDiscovering verifies stopDiscovery returns nil
// when no discovery was in progress.
func TestStopDiscoveryNoopWhenNotDiscovering(t *testing.T) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		t.Skipf("skipping: no system D-Bus available: %v", err)
	}
	defer conn.Close()

	s := &Scanner{
		conn:        conn,
		adapterPath: "/org/bluez/hci0",
		discovering: false,
		deviceSeen:  make(map[string]time.Time),
	}

	if err := s.stopDiscovery(); err != nil {
		t.Errorf("stopDiscovery() when not discovering should return nil, got: %v", err)
	}
}

// TestConnectAndReadReturnsError verifies that connectAndRead returns a wrapped
// error when the D-Bus connection is closed (cannot connect to device).
func TestConnectAndReadReturnsError(t *testing.T) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		t.Skipf("skipping: no system D-Bus available: %v", err)
	}
	conn.Close()

	s := &Scanner{
		conn:        conn,
		adapterPath: "/org/bluez/hci0",
		deviceSeen:  make(map[string]time.Time),
	}

	err = s.connectAndRead(context.Background(), "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF")
	if err == nil {
		t.Error("connectAndRead() on closed connection should return error, got nil")
	}
	// Verify the error is wrapped with context
	errStr := err.Error()
	if !strings.Contains(errStr, "connect to device") && !strings.Contains(errStr, "stop discovery") {
		t.Errorf("connectAndRead() error should contain wrapped context, got: %v", err)
	}
}

// TestStartScanNoopWhenAlreadyDiscovering verifies startScan returns nil
// when discovery is already in progress.
func TestStartScanNoopWhenAlreadyDiscovering(t *testing.T) {
	s := &Scanner{
		discovering: true,
		deviceSeen:  make(map[string]time.Time),
	}

	if err := s.startScan(); err != nil {
		t.Errorf("startScan() when already discovering should return nil, got: %v", err)
	}
}

// TestScannerRunPreCancelledContext verifies that Run exits immediately
// when given an already-cancelled context.
func TestScannerRunPreCancelledContext(t *testing.T) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		t.Skipf("skipping: no system D-Bus available: %v", err)
	}
	defer conn.Close()

	s := &Scanner{
		conn:        conn,
		adapterPath: "/org/bluez/hci0",
		deviceSeen:  make(map[string]time.Time),
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	done := make(chan error, 1)
	go func() {
		done <- s.Run(ctx, 1*time.Second)
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Scanner.Run returned error: %v, want nil on cancelled context", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Scanner.Run did not return with pre-cancelled context")
	}
}
