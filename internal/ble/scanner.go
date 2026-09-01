package ble

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/fallback-wifi/wifi-scanner/internal/bluez"
	"github.com/fallback-wifi/wifi-scanner/internal/config"
	"github.com/fallback-wifi/wifi-scanner/internal/keys"
	"github.com/fallback-wifi/wifi-scanner/internal/wifi"
)

const (
	cooldownPerDevice = 30 * time.Second
	deviceSeenMaxAge  = 1 * time.Hour
	deviceSeenCleanup = 10 * time.Minute
	connectTimeout    = 30 * time.Second
)

// Scanner handles BLE scanning and WiFi credential processing.
type Scanner struct {
	conn        *dbus.Conn
	adapterPath dbus.ObjectPath
	trustedKeys []keys.TrustedKey
	wifiApplier wifi.WifiApplier

	ctx         context.Context // set by Run, used by background goroutines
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

	adapterPath, err := bluez.FindAdapter(conn, bluez.AdapterIface)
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
	s.ctx = ctx

	// Subscribe to D-Bus signals
	if err := s.conn.AddMatchSignal(
		dbus.WithMatchInterface(bluez.DbusOM),
		dbus.WithMatchMember("InterfacesAdded"),
	); err != nil {
		return fmt.Errorf("add InterfacesAdded match: %w", err)
	}

	if err := s.conn.AddMatchSignal(
		dbus.WithMatchInterface(bluez.DbusProp),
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
		if err := s.startScan(); err != nil {
			fmt.Printf("[SCAN] Initial scan error: %v\n", err)
		}
	} else {
		fmt.Println("[INIT] WiFi already connected, sleeping until disconnected")
	}

	for {
		select {
		case <-ctx.Done():
			fmt.Println("[SCAN] Shutting down scanner...")
			if err := s.stopDiscovery(); err != nil {
				fmt.Printf("[SCAN] Shutdown stop discovery error: %v\n", err)
			}
			return nil
		case sig := <-signals:
			s.handleSignal(sig)
		case <-ticker.C:
			if isWifiConnected() {
				// WiFi is up — stop scanning, save power
				s.mu.Lock()
				disc := s.discovering
				s.mu.Unlock()
				if disc {
					fmt.Println("[SCAN] WiFi connected, stopping BLE scan")
					if err := s.stopDiscovery(); err != nil {
						fmt.Printf("[SCAN] Stop discovery error: %v\n", err)
					}
				}
			} else {
				// Never restart discovery while a GATT connect/apply is in
				// flight: connectAndRead stops discovery on purpose (BlueZ
				// needs it off for reliable LE connections) and restarts it
				// itself when done.
				s.mu.Lock()
				busy := s.processing
				s.mu.Unlock()
				if !busy {
					if err := s.startScan(); err != nil {
						fmt.Printf("[SCAN] Start scan error: %v\n", err)
					}
				}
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

func (s *Scanner) startScan() error {
	s.mu.Lock()
	alreadyDiscovering := s.discovering
	s.mu.Unlock()

	if alreadyDiscovering {
		return nil
	}

	adapter := s.conn.Object(bluez.BluezBus, s.adapterPath)

	// Set discovery filter for BLE only
	filter := map[string]dbus.Variant{
		"UUIDs":     dbus.MakeVariant([]string{config.ServiceUUID}),
		"Transport": dbus.MakeVariant("le"),
	}
	if err := adapter.Call(bluez.AdapterIface+".SetDiscoveryFilter", 0, filter).Err; err != nil {
		return fmt.Errorf("set discovery filter: %w", err)
	}

	if err := adapter.Call(bluez.AdapterIface+".StartDiscovery", 0).Err; err != nil {
		if strings.Contains(err.Error(), "InProgress") {
			s.mu.Lock()
			s.discovering = true
			s.mu.Unlock()
			return nil
		}
		return fmt.Errorf("start discovery: %w", err)
	}

	s.mu.Lock()
	s.discovering = true
	s.mu.Unlock()
	fmt.Println("[SCAN] Scanning for wifi-push beacons...")
	return nil
}

func (s *Scanner) stopDiscovery() error {
	s.mu.Lock()
	wasDiscovering := s.discovering
	s.mu.Unlock()

	if wasDiscovering {
		adapter := s.conn.Object(bluez.BluezBus, s.adapterPath)
		if err := adapter.Call(bluez.AdapterIface+".StopDiscovery", 0).Err; err != nil {
			// Reset discovering flag even on failure so scanner can
			// attempt recovery on the next tick instead of getting stuck.
			s.mu.Lock()
			s.discovering = false
			s.mu.Unlock()
			return fmt.Errorf("stop discovery: %w", err)
		}
		s.mu.Lock()
		s.discovering = false
		s.mu.Unlock()
	}
	return nil
}

// Close closes the D-Bus connection.
func (s *Scanner) Close() {
	s.conn.Close()
}
