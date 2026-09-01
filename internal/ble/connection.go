package ble

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/fallback-wifi/wifi-scanner/internal/bluez"
	"github.com/fallback-wifi/wifi-scanner/internal/config"
	"github.com/fallback-wifi/wifi-scanner/internal/crypto"
	"github.com/fallback-wifi/wifi-scanner/internal/protocol"
	"github.com/fallback-wifi/wifi-scanner/internal/wifi"
)

func (s *Scanner) connectAndRead(parentCtx context.Context, devicePath dbus.ObjectPath) error {
	ctx, cancel := context.WithTimeout(parentCtx, connectTimeout)
	defer cancel()

	defer func() {
		s.mu.Lock()
		s.processing = false
		s.mu.Unlock()

		// Remove device so we can rediscover it
		adapter := s.conn.Object(bluez.BluezBus, s.adapterPath)
		rmCtx, rmCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer rmCancel()
		if err := adapter.CallWithContext(rmCtx, bluez.AdapterIface+".RemoveDevice", 0, devicePath).Err; err != nil {
			fmt.Printf("[BLE] RemoveDevice warning: %v\n", err)
		}

		// Restart discovery after processing, but not during shutdown and
		// not when WiFi just came up — the contract is radio off while
		// connected (the ticker re-scans if WiFi drops again).
		if parentCtx.Err() == nil && !isWifiConnected() {
			if err := s.stopDiscovery(); err != nil {
				fmt.Printf("[BLE] Post-process stop discovery error: %v\n", err)
			}
			if err := s.startScan(); err != nil {
				fmt.Printf("[BLE] Post-process start scan error: %v\n", err)
			}
		}
	}()

	// Stop discovery before connecting — BlueZ requires this for reliable LE connections
	if err := s.stopDiscovery(); err != nil {
		fmt.Printf("[BLE] Pre-connect stop discovery error: %v\n", err)
	}

	device := s.conn.Object(bluez.BluezBus, devicePath)

	// Connect via LE
	fmt.Println("[BLE] Connecting...")
	if err := device.CallWithContext(ctx, bluez.DeviceIface+".Connect", 0).Err; err != nil {
		return fmt.Errorf("connect to device: %w", err)
	}
	defer func() {
		// Use a short timeout for disconnect — don't block cleanup indefinitely.
		disconnCtx, disconnCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer disconnCancel()
		if err := device.CallWithContext(disconnCtx, bluez.DeviceIface+".Disconnect", 0).Err; err != nil {
			fmt.Printf("[BLE] Disconnect warning: %v\n", err)
		}
	}()

	// Wait for ServicesResolved using D-Bus signal instead of polling
	if err := s.waitServicesResolved(ctx, devicePath); err != nil {
		return fmt.Errorf("wait services resolved: %w", err)
	}

	// Find GATT characteristics
	handshakePath, payloadPath, err := s.findCharacteristics()
	if err != nil {
		return fmt.Errorf("find characteristics: %w", err)
	}

	// Generate ephemeral X25519 keypair
	kp, err := crypto.GenerateECDHKeypair()
	if err != nil {
		return fmt.Errorf("generate ECDH keypair: %w", err)
	}
	defer func() {
		for i := range kp.PrivateKey {
			kp.PrivateKey[i] = 0
		}
	}()

	// Subscribe to payload notifications BEFORE writing the handshake
	// to avoid a race where the peripheral responds before we're listening.
	notifyCh, cleanup, err := s.subscribePayloadNotification(ctx, payloadPath)
	if err != nil {
		return fmt.Errorf("subscribe payload notification: %w", err)
	}
	defer cleanup()

	// Write public key to handshake characteristic
	handshakeChrc := s.conn.Object(bluez.BluezBus, handshakePath)
	pubBytes := make([]byte, 32)
	copy(pubBytes, kp.PublicKey[:])
	if err := handshakeChrc.CallWithContext(ctx, bluez.GattChrc+".WriteValue", 0, pubBytes, map[string]dbus.Variant{}).Err; err != nil {
		return fmt.Errorf("write handshake: %w", err)
	}
	fmt.Println("[BLE] Handshake sent (32B X25519 public key)")

	// Wait for the payload notification
	if err := s.waitForNotification(ctx, notifyCh, payloadPath); err != nil {
		return fmt.Errorf("wait for payload notification: %w", err)
	}

	// Read encrypted payload
	payloadChrc := s.conn.Object(bluez.BluezBus, payloadPath)
	var raw []byte
	if err := payloadChrc.CallWithContext(ctx, bluez.GattChrc+".ReadValue", 0, map[string]dbus.Variant{}).Store(&raw); err != nil {
		return fmt.Errorf("read payload: %w", err)
	}
	if len(raw) > config.MaxPayloadSize {
		return fmt.Errorf("payload too large (%d bytes, max %d)", len(raw), config.MaxPayloadSize)
	}
	fmt.Printf("[BLE] Read %d bytes (encrypted)\n", len(raw))

	// Decrypt and verify
	cfg, err := protocol.DecryptAndVerify(raw, kp.PrivateKey, s.trustedKeys)
	if err != nil {
		if strings.Contains(err.Error(), "no trusted key") {
			return fmt.Errorf("untrusted signature: %w", err)
		}
		return fmt.Errorf("decrypt and verify: %w", err)
	}

	masked := wifi.MaskSSID(cfg.SSID)
	fmt.Printf("[VERIFY] Signature valid, decrypted! SSID: %s\n", masked)

	if wifi.WasRecentlyApplied(cfg.SSID) {
		fmt.Printf("[SKIP] '%s' was recently applied, skipping\n", masked)
		return nil
	}

	// Pass parentCtx, not ctx: activation legitimately takes longer than the
	// BLE connect budget, but must still be cancellable on shutdown.
	if err := s.wifiApplier.Apply(parentCtx, cfg.SSID, cfg.PSK); err != nil {
		return fmt.Errorf("apply wifi: %w", err)
	}

	return nil
}

func (s *Scanner) waitServicesResolved(ctx context.Context, devicePath dbus.ObjectPath) error {
	// Subscribe to PropertiesChanged on this specific device
	ch := make(chan *dbus.Signal, 16)
	s.conn.Signal(ch)
	defer s.conn.RemoveSignal(ch)

	// Check current state first
	obj := s.conn.Object(bluez.BluezBus, devicePath)
	var resolved dbus.Variant
	if err := obj.Call(bluez.DbusProp+".Get", 0, bluez.DeviceIface, "ServicesResolved").Store(&resolved); err == nil {
		if v, ok := resolved.Value().(bool); ok && v {
			return nil
		}
	}

	for {
		select {
		case sig := <-ch:
			if sig.Path != devicePath || sig.Name != bluez.DbusProp+".PropertiesChanged" {
				continue
			}
			if len(sig.Body) < 2 {
				continue
			}
			iface, _ := sig.Body[0].(string)
			if iface != bluez.DeviceIface {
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

	payloadChrc := s.conn.Object(bluez.BluezBus, payloadPath)
	if err := payloadChrc.CallWithContext(ctx, bluez.GattChrc+".StartNotify", 0).Err; err != nil {
		s.conn.RemoveSignal(ch)
		return nil, nil, fmt.Errorf("start notify on payload: %w", err)
	}

	cleanup := func() {
		payloadChrc.Call(bluez.GattChrc+".StopNotify", 0)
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

func (s *Scanner) findCharacteristics() (handshake, payload dbus.ObjectPath, err error) {
	obj := s.conn.Object(bluez.BluezBus, "/")
	var managed map[dbus.ObjectPath]map[string]map[string]dbus.Variant
	if err := obj.Call(bluez.DbusOM+".GetManagedObjects", 0).Store(&managed); err != nil {
		return "", "", fmt.Errorf("get managed objects: %w", err)
	}

	for path, ifaces := range managed {
		chrcProps, ok := ifaces[bluez.GattChrc]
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
