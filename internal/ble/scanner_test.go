package ble

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/fallback-wifi/wifi-scanner/internal/bluez"
)

func TestIsPayloadValueChange(t *testing.T) {
	payloadPath := dbus.ObjectPath("/org/bluez/hci0/dev_AA_BB/service0010/char0011")

	tests := []struct {
		name   string
		sig    *dbus.Signal
		want   bool
	}{
		{
			name: "valid payload value change",
			sig: &dbus.Signal{
				Path: payloadPath,
				Name: bluez.DbusProp + ".PropertiesChanged",
				Body: []interface{}{
					bluez.GattChrc,
					map[string]dbus.Variant{
						"Value": dbus.MakeVariant([]byte{0x01, 0x02}),
					},
				},
			},
			want: true,
		},
		{
			name: "wrong path",
			sig: &dbus.Signal{
				Path: "/org/bluez/hci0/dev_CC_DD/service0010/char0011",
				Name: bluez.DbusProp + ".PropertiesChanged",
				Body: []interface{}{
					bluez.GattChrc,
					map[string]dbus.Variant{
						"Value": dbus.MakeVariant([]byte{0x01}),
					},
				},
			},
			want: false,
		},
		{
			name: "wrong signal name",
			sig: &dbus.Signal{
				Path: payloadPath,
				Name: "org.freedesktop.DBus.ObjectManager.InterfacesAdded",
				Body: []interface{}{
					bluez.GattChrc,
					map[string]dbus.Variant{
						"Value": dbus.MakeVariant([]byte{0x01}),
					},
				},
			},
			want: false,
		},
		{
			name: "wrong interface",
			sig: &dbus.Signal{
				Path: payloadPath,
				Name: bluez.DbusProp + ".PropertiesChanged",
				Body: []interface{}{
					bluez.DeviceIface,
					map[string]dbus.Variant{
						"Value": dbus.MakeVariant([]byte{0x01}),
					},
				},
			},
			want: false,
		},
		{
			name: "no Value property in changed",
			sig: &dbus.Signal{
				Path: payloadPath,
				Name: bluez.DbusProp + ".PropertiesChanged",
				Body: []interface{}{
					bluez.GattChrc,
					map[string]dbus.Variant{
						"Notifying": dbus.MakeVariant(true),
					},
				},
			},
			want: false,
		},
		{
			name: "empty body",
			sig: &dbus.Signal{
				Path: payloadPath,
				Name: bluez.DbusProp + ".PropertiesChanged",
				Body: []interface{}{},
			},
			want: false,
		},
		{
			name: "body too short",
			sig: &dbus.Signal{
				Path: payloadPath,
				Name: bluez.DbusProp + ".PropertiesChanged",
				Body: []interface{}{bluez.GattChrc},
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isPayloadValueChange(tt.sig, payloadPath)
			if got != tt.want {
				t.Errorf("isPayloadValueChange() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIsWifiConnectedGracefulFailure(t *testing.T) {
	// In CI/test environments without nmcli, isWifiConnected should return false.
	result := isWifiConnected()
	if result {
		t.Log("isWifiConnected returned true — WiFi present in test environment")
	}
}

func TestParseNmcliDeviceState(t *testing.T) {
	tests := []struct {
		name   string
		output string
		want   bool
	}{
		{
			name:   "wlan0 connected",
			output: "wlan0:connected\nlo:unmanaged\n",
			want:   true,
		},
		{
			name:   "wlp2s0 connected",
			output: "wlp2s0:connected\neth0:connected\n",
			want:   true,
		},
		{
			name:   "wlan0 disconnected",
			output: "wlan0:disconnected\neth0:connected\n",
			want:   false,
		},
		{
			name:   "wlan-mon0 disconnected should not false-positive",
			output: "wlan-mon0:disconnected\n",
			want:   false,
		},
		{
			name:   "wlan-mon0 connected should not match monitor interface",
			output: "wlan-mon0:connected\n",
			want:   false,
		},
		{
			name:   "wlan0mon connected should not match monitor interface",
			output: "wlan0mon:connected\n",
			want:   false,
		},
		{
			name:   "device name containing connected substring",
			output: "wlan-connected0:disconnected\n",
			want:   false,
		},
		{
			name:   "empty output",
			output: "",
			want:   false,
		},
		{
			name:   "no wifi interfaces",
			output: "eth0:connected\nlo:unmanaged\n",
			want:   false,
		},
		{
			name:   "malformed line no colon",
			output: "wlan0connected\n",
			want:   false,
		},
		{
			name:   "qualified connected state matches",
			output: "wlan0:connected (externally)\n",
			want:   true,
		},
		{
			name:   "multiple interfaces one connected",
			output: "wlan0:disconnected\nwlan1:connected\neth0:unmanaged\n",
			want:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseNmcliDeviceState(tt.output)
			if got != tt.want {
				t.Errorf("parseNmcliDeviceState(%q) = %v, want %v", tt.output, got, tt.want)
			}
		})
	}
}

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

	err = s.connectAndRead("/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF")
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
