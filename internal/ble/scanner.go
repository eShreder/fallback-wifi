package ble

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/fallback-wifi/wifi-scanner/internal/bluez"
	"github.com/fallback-wifi/wifi-scanner/internal/config"
	"github.com/fallback-wifi/wifi-scanner/internal/crypto"
	"github.com/fallback-wifi/wifi-scanner/internal/keys"
	"github.com/fallback-wifi/wifi-scanner/internal/protocol"
	"github.com/fallback-wifi/wifi-scanner/internal/wifi"
)

const (
	bluezBus      = "org.bluez"
	dbusOM        = "org.freedesktop.DBus.ObjectManager"
	dbusProp      = "org.freedesktop.DBus.Properties"
	adapterIface  = "org.bluez.Adapter1"
	deviceIface   = "org.bluez.Device1"
	gattChrcIface = "org.bluez.GattCharacteristic1"

	cooldownPerDevice    = 30 * time.Second
	deviceSeenMaxAge     = 1 * time.Hour
	deviceSeenCleanup    = 10 * time.Minute
	connectTimeout       = 30 * time.Second
)

// Scanner handles BLE scanning and WiFi credential processing.
type Scanner struct {
	conn        *dbus.Conn
	adapterPath dbus.ObjectPath
	trustedKeys []keys.TrustedKey
	wifiApplier wifi.WifiApplier

	mu          sync.Mutex
	processing  bool
	discovering bool
	deviceSeen  map[string]time.Time // rate limiting per device address
}

// NewScanner creates a new BLE scanner connected to the system D-Bus.
func NewScanner(trustedKeys []keys.TrustedKey, wifiApplier wifi.WifiApplier) (*Scanner, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, fmt.Errorf("connect system bus: %w", err)
	}

	adapterPath, err := bluez.FindAdapter(conn, adapterIface)
	if err != nil {
		conn.Close()
		return nil, err
	}

	fmt.Printf("[INIT] Using adapter: %s\n", adapterPath)

	return &Scanner{
		conn:        conn,
		adapterPath: adapterPath,
		trustedKeys: trustedKeys,
		wifiApplier: wifiApplier,
		deviceSeen:  make(map[string]time.Time),
	}, nil
}

// Run starts the scanner loop. It blocks until the context is cancelled or an error occurs.
func (s *Scanner) Run(ctx context.Context, scanInterval time.Duration) error {
	// Subscribe to D-Bus signals
	if err := s.conn.AddMatchSignal(
		dbus.WithMatchInterface(dbusOM),
		dbus.WithMatchMember("InterfacesAdded"),
	); err != nil {
		return fmt.Errorf("add InterfacesAdded match: %w", err)
	}

	if err := s.conn.AddMatchSignal(
		dbus.WithMatchInterface(dbusProp),
		dbus.WithMatchMember("PropertiesChanged"),
	); err != nil {
		return fmt.Errorf("add PropertiesChanged match: %w", err)
	}

	signals := make(chan *dbus.Signal, 32)
	s.conn.Signal(signals)
	defer s.conn.RemoveSignal(signals)

	// Periodic re-scan ticker
	ticker := time.NewTicker(scanInterval)
	defer ticker.Stop()

	// Periodic cleanup of old deviceSeen entries
	cleanupTicker := time.NewTicker(deviceSeenCleanup)
	defer cleanupTicker.Stop()

	fmt.Println("[INIT] WiFi scanner running. Waiting for wifi-push beacons...")

	// Start first scan (only if no WiFi)
	if !isWifiConnected() {
		s.startScan()
	} else {
		fmt.Println("[INIT] WiFi already connected, sleeping until disconnected")
	}

	for {
		select {
		case <-ctx.Done():
			fmt.Println("[SCAN] Shutting down scanner...")
			s.stopDiscovery()
			return nil
		case sig := <-signals:
			s.handleSignal(sig)
		case <-ticker.C:
			if isWifiConnected() {
				// WiFi is up — stop scanning, save power
				if s.discovering {
					fmt.Println("[SCAN] WiFi connected, stopping BLE scan")
					s.stopDiscovery()
				}
			} else {
				s.startScan()
			}
		case <-cleanupTicker.C:
			s.cleanupOldDevices()
		}
	}
}

func (s *Scanner) cleanupOldDevices() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for addr, lastSeen := range s.deviceSeen {
		if now.Sub(lastSeen) > deviceSeenMaxAge {
			delete(s.deviceSeen, addr)
		}
	}
}

func (s *Scanner) startScan() {
	s.mu.Lock()
	alreadyDiscovering := s.discovering
	s.mu.Unlock()

	if alreadyDiscovering {
		return
	}

	adapter := s.conn.Object(bluezBus, s.adapterPath)

	// Set discovery filter for BLE only
	filter := map[string]dbus.Variant{
		"UUIDs":     dbus.MakeVariant([]string{config.ServiceUUID}),
		"Transport": dbus.MakeVariant("le"),
	}
	if err := adapter.Call(adapterIface+".SetDiscoveryFilter", 0, filter).Err; err != nil {
		fmt.Printf("[SCAN] SetDiscoveryFilter error: %v\n", err)
		return
	}

	if err := adapter.Call(adapterIface+".StartDiscovery", 0).Err; err != nil {
		if strings.Contains(err.Error(), "InProgress") {
			s.mu.Lock()
			s.discovering = true
			s.mu.Unlock()
		} else {
			fmt.Printf("[SCAN] StartDiscovery error: %v\n", err)
		}
	} else {
		s.mu.Lock()
		s.discovering = true
		s.mu.Unlock()
		fmt.Println("[SCAN] Scanning for wifi-push beacons...")
	}
}

func (s *Scanner) stopDiscovery() {
	s.mu.Lock()
	wasDiscovering := s.discovering
	s.discovering = false
	s.mu.Unlock()

	if wasDiscovering {
		adapter := s.conn.Object(bluezBus, s.adapterPath)
		if err := adapter.Call(adapterIface+".StopDiscovery", 0).Err; err != nil {
			fmt.Printf("[SCAN] StopDiscovery warning: %v\n", err)
		}
	}
}

func (s *Scanner) handleSignal(sig *dbus.Signal) {
	switch sig.Name {
	case dbusOM + ".InterfacesAdded":
		if len(sig.Body) < 2 {
			return
		}
		path, ok := sig.Body[0].(dbus.ObjectPath)
		if !ok {
			return
		}
		ifaces, ok := sig.Body[1].(map[string]map[string]dbus.Variant)
		if !ok {
			return
		}
		if devProps, ok := ifaces[deviceIface]; ok {
			s.checkDevice(path, devProps)
		}

	case dbusProp + ".PropertiesChanged":
		if len(sig.Body) < 1 {
			return
		}
		ifaceName, ok := sig.Body[0].(string)
		if !ok || ifaceName != deviceIface {
			return
		}
		// Get full device properties
		path := sig.Path
		props, err := s.getDeviceProperties(path)
		if err != nil {
			fmt.Printf("[SCAN] getDeviceProperties error for %s: %v\n", path, err)
			return
		}
		s.checkDevice(path, props)
	}
}

func (s *Scanner) getDeviceProperties(path dbus.ObjectPath) (map[string]dbus.Variant, error) {
	obj := s.conn.Object(bluezBus, path)
	var props map[string]dbus.Variant
	err := obj.Call(dbusProp+".GetAll", 0, deviceIface).Store(&props)
	return props, err
}

func (s *Scanner) checkDevice(path dbus.ObjectPath, properties map[string]dbus.Variant) {
	s.mu.Lock()
	if s.processing {
		s.mu.Unlock()
		return
	}

	// Check UUIDs
	uuidsVariant, ok := properties["UUIDs"]
	if !ok {
		s.mu.Unlock()
		return
	}

	uuids, ok := uuidsVariant.Value().([]string)
	if !ok {
		s.mu.Unlock()
		return
	}

	found := false
	for _, u := range uuids {
		if strings.EqualFold(u, config.ServiceUUID) {
			found = true
			break
		}
	}
	if !found {
		s.mu.Unlock()
		return
	}

	// Rate limiting per device
	addr := string(path) // use D-Bus path as device identifier
	if lastSeen, ok := s.deviceSeen[addr]; ok && time.Since(lastSeen) < cooldownPerDevice {
		s.mu.Unlock()
		return
	}
	s.deviceSeen[addr] = time.Now()
	s.processing = true
	s.mu.Unlock()

	name := ""
	if v, ok := properties["Name"]; ok {
		if n, ok := v.Value().(string); ok {
			name = n
		}
	}
	fmt.Printf("[SCAN] Found wifi-push device: %s (%s)\n", name, path)

	go s.connectAndRead(path)
}

func (s *Scanner) connectAndRead(devicePath dbus.ObjectPath) {
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()

	defer func() {
		s.mu.Lock()
		s.processing = false
		s.mu.Unlock()

		// Remove device so we can rediscover it
		adapter := s.conn.Object(bluezBus, s.adapterPath)
		rmCtx, rmCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer rmCancel()
		if err := adapter.CallWithContext(rmCtx, adapterIface+".RemoveDevice", 0, devicePath).Err; err != nil {
			fmt.Printf("[BLE] RemoveDevice warning: %v\n", err)
		}

		// Restart discovery after processing
		s.stopDiscovery()
		s.startScan()
	}()

	// Stop discovery before connecting — BlueZ requires this for reliable LE connections
	s.stopDiscovery()

	device := s.conn.Object(bluezBus, devicePath)

	// Connect via LE
	fmt.Println("[BLE] Connecting...")
	if err := device.CallWithContext(ctx, deviceIface+".Connect", 0).Err; err != nil {
		fmt.Printf("[BLE] Connect error: %v\n", err)
		return
	}
	defer func() {
		// Use a short timeout for disconnect — don't block cleanup indefinitely.
		disconnCtx, disconnCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer disconnCancel()
		if err := device.CallWithContext(disconnCtx, deviceIface+".Disconnect", 0).Err; err != nil {
			fmt.Printf("[BLE] Disconnect warning: %v\n", err)
		}
	}()

	// Wait for ServicesResolved using D-Bus signal instead of polling
	if err := s.waitServicesResolved(ctx, devicePath); err != nil {
		fmt.Printf("[BLE] %v\n", err)
		return
	}

	// Find GATT characteristics
	handshakePath, payloadPath, err := s.findCharacteristics()
	if err != nil {
		fmt.Printf("[BLE] %v\n", err)
		return
	}

	// Generate ephemeral X25519 keypair
	kp, err := crypto.GenerateECDHKeypair()
	if err != nil {
		fmt.Printf("[BLE] %v\n", err)
		return
	}

	// Subscribe to payload notifications BEFORE writing the handshake
	// to avoid a race where the peripheral responds before we're listening.
	notifyCh, cleanup, err := s.subscribePayloadNotification(ctx, payloadPath)
	if err != nil {
		fmt.Printf("[BLE] %v\n", err)
		return
	}
	defer cleanup()

	// Write public key to handshake characteristic
	handshakeChrc := s.conn.Object(bluezBus, handshakePath)
	pubBytes := make([]byte, 32)
	copy(pubBytes, kp.PublicKey[:])
	if err := handshakeChrc.CallWithContext(ctx, gattChrcIface+".WriteValue", 0, pubBytes, map[string]dbus.Variant{}).Err; err != nil {
		fmt.Printf("[BLE] Write handshake error: %v\n", err)
		return
	}
	fmt.Println("[BLE] Handshake sent (32B X25519 public key)")

	// Wait for the payload notification
	if err := s.waitForNotification(ctx, notifyCh, payloadPath); err != nil {
		fmt.Printf("[BLE] %v\n", err)
		return
	}

	// Read encrypted payload
	payloadChrc := s.conn.Object(bluezBus, payloadPath)
	var raw []byte
	if err := payloadChrc.CallWithContext(ctx, gattChrcIface+".ReadValue", 0, map[string]dbus.Variant{}).Store(&raw); err != nil {
		fmt.Printf("[BLE] Read payload error: %v\n", err)
		return
	}
	if len(raw) > config.MaxPayloadSize {
		fmt.Printf("[BLE] Payload too large (%d bytes, max %d) — rejecting\n", len(raw), config.MaxPayloadSize)
		return
	}
	fmt.Printf("[BLE] Read %d bytes (encrypted)\n", len(raw))

	// Decrypt and verify
	cfg, err := protocol.DecryptAndVerify(raw, kp.PrivateKey, s.trustedKeys)
	if err != nil {
		if strings.Contains(err.Error(), "no trusted key") {
			fmt.Println("[VERIFY] INVALID SIGNATURE — ignoring untrusted payload")
		} else {
			fmt.Printf("[ERROR] %v\n", err)
		}
		return
	}

	masked := wifi.MaskSSID(cfg.SSID)
	fmt.Printf("[VERIFY] Signature valid, decrypted! SSID: %s\n", masked)

	if wifi.WasRecentlyApplied(cfg.SSID) {
		fmt.Printf("[SKIP] '%s' was recently applied, skipping\n", masked)
		return
	}

	if err := s.wifiApplier.Apply(cfg.SSID, cfg.PSK); err != nil {
		fmt.Printf("[WIFI] Apply failed: %v\n", err)
	}
}

func (s *Scanner) waitServicesResolved(ctx context.Context, devicePath dbus.ObjectPath) error {
	// Subscribe to PropertiesChanged on this specific device
	ch := make(chan *dbus.Signal, 16)
	s.conn.Signal(ch)
	defer s.conn.RemoveSignal(ch)

	// Check current state first
	obj := s.conn.Object(bluezBus, devicePath)
	var resolved dbus.Variant
	if err := obj.Call(dbusProp+".Get", 0, deviceIface, "ServicesResolved").Store(&resolved); err == nil {
		if v, ok := resolved.Value().(bool); ok && v {
			return nil
		}
	}

	for {
		select {
		case sig := <-ch:
			if sig.Path != devicePath || sig.Name != dbusProp+".PropertiesChanged" {
				continue
			}
			if len(sig.Body) < 2 {
				continue
			}
			iface, _ := sig.Body[0].(string)
			if iface != deviceIface {
				continue
			}
			changed, _ := sig.Body[1].(map[string]dbus.Variant)
			if v, ok := changed["ServicesResolved"]; ok {
				if resolved, ok := v.Value().(bool); ok && resolved {
					return nil
				}
			}
		case <-ctx.Done():
			return fmt.Errorf("timeout waiting for services to resolve")
		}
	}
}

// subscribePayloadNotification registers a D-Bus signal listener and starts
// notifications on the payload characteristic. It returns a channel that
// receives signals, and a cleanup function. This must be called BEFORE writing
// the handshake to avoid missing a fast peripheral response.
func (s *Scanner) subscribePayloadNotification(ctx context.Context, payloadPath dbus.ObjectPath) (<-chan *dbus.Signal, func(), error) {
	ch := make(chan *dbus.Signal, 16)
	s.conn.Signal(ch)

	payloadChrc := s.conn.Object(bluezBus, payloadPath)
	if err := payloadChrc.CallWithContext(ctx, gattChrcIface+".StartNotify", 0).Err; err != nil {
		s.conn.RemoveSignal(ch)
		return nil, nil, fmt.Errorf("start notify on payload: %w", err)
	}

	cleanup := func() {
		payloadChrc.Call(gattChrcIface+".StopNotify", 0)
		s.conn.RemoveSignal(ch)
	}
	return ch, cleanup, nil
}

// waitForNotification blocks until a PropertiesChanged signal for the payload
// characteristic is received or the context is cancelled.
func (s *Scanner) waitForNotification(ctx context.Context, ch <-chan *dbus.Signal, payloadPath dbus.ObjectPath) error {
	for {
		select {
		case sig := <-ch:
			if !isPayloadValueChange(sig, payloadPath) {
				continue
			}
			return nil
		case <-ctx.Done():
			return fmt.Errorf("timeout waiting for payload notification")
		}
	}
}

// isPayloadValueChange returns true if the D-Bus signal represents a
// PropertiesChanged event on the given path with a "Value" property update
// on the GattCharacteristic1 interface.
func isPayloadValueChange(sig *dbus.Signal, payloadPath dbus.ObjectPath) bool {
	if sig.Path != payloadPath || sig.Name != dbusProp+".PropertiesChanged" {
		return false
	}
	if len(sig.Body) < 2 {
		return false
	}
	iface, _ := sig.Body[0].(string)
	if iface != gattChrcIface {
		return false
	}
	changed, _ := sig.Body[1].(map[string]dbus.Variant)
	_, ok := changed["Value"]
	return ok
}

func (s *Scanner) findCharacteristics() (handshake, payload dbus.ObjectPath, err error) {
	obj := s.conn.Object(bluezBus, "/")
	var managed map[dbus.ObjectPath]map[string]map[string]dbus.Variant
	if err := obj.Call(dbusOM+".GetManagedObjects", 0).Store(&managed); err != nil {
		return "", "", fmt.Errorf("get managed objects: %w", err)
	}

	for path, ifaces := range managed {
		chrcProps, ok := ifaces[gattChrcIface]
		if !ok {
			continue
		}
		uuidVariant, ok := chrcProps["UUID"]
		if !ok {
			continue
		}
		uuid, ok := uuidVariant.Value().(string)
		if !ok {
			continue
		}

		switch strings.ToLower(uuid) {
		case config.HandshakeUUID:
			handshake = path
		case config.PayloadUUID:
			payload = path
		}
	}

	if handshake == "" || payload == "" {
		return "", "", fmt.Errorf("required characteristics not found")
	}

	return handshake, payload, nil
}

// isWifiConnected checks if any WiFi interface is connected via nmcli.
func isWifiConnected() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "nmcli", "-t", "-f", "DEVICE,STATE", "dev").Output()
	if err != nil {
		fmt.Printf("[SCAN] Warning: nmcli check failed: %v (assuming WiFi down)\n", err)
		return false
	}
	return parseNmcliDeviceState(string(out))
}

// parseNmcliDeviceState parses nmcli -t -f DEVICE,STATE dev output and returns
// true if any wifi interface (wl* or wlan*) has state starting with "connected".
// This handles qualified states like "connected (site)" or "connected (externally)".
// Uses split-based parsing to avoid false positives from device names
// containing "connected" (e.g. "wlan-connected0:disconnected").
// Excludes monitor-mode interfaces (e.g. "wlan-mon0", "wlan0mon").
func parseNmcliDeviceState(output string) bool {
	for _, line := range strings.Split(output, "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		device, state := parts[0], parts[1]
		if strings.HasPrefix(device, "wl") && !strings.Contains(device, "mon") && strings.HasPrefix(state, "connected") {
			return true
		}
	}
	return false
}

// Close closes the D-Bus connection.
func (s *Scanner) Close() {
	s.conn.Close()
}
