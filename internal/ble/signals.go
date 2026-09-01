package ble

import (
	"fmt"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/fallback-wifi/wifi-scanner/internal/bluez"
	"github.com/fallback-wifi/wifi-scanner/internal/config"
)

func (s *Scanner) handleSignal(sig *dbus.Signal) {
	switch sig.Name {
	case bluez.DbusOM + ".InterfacesAdded":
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
		if devProps, ok := ifaces[bluez.DeviceIface]; ok {
			s.checkDevice(path, devProps)
		}

	case bluez.DbusProp + ".PropertiesChanged":
		if len(sig.Body) < 1 {
			return
		}
		ifaceName, ok := sig.Body[0].(string)
		if !ok || ifaceName != bluez.DeviceIface {
			return
		}
		// Get full device properties — may fail if the device was just
		// removed (race with connectAndRead cleanup); silently ignore.
		path := sig.Path
		props, err := s.getDeviceProperties(path)
		if err != nil {
			return
		}
		s.checkDevice(path, props)
	}
}

func (s *Scanner) getDeviceProperties(path dbus.ObjectPath) (map[string]dbus.Variant, error) {
	obj := s.conn.Object(bluez.BluezBus, path)
	var props map[string]dbus.Variant
	err := obj.Call(bluez.DbusProp+".GetAll", 0, bluez.DeviceIface).Store(&props)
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
			name = config.SanitizeBLEName(n)
		}
	}
	fmt.Printf("[SCAN] Found wifi-push device: %s (%s)\n", name, path)

	go func() {
		if err := s.connectAndRead(s.ctx, path); err != nil {
			fmt.Printf("[BLE] connectAndRead failed for %s: %v\n", path, err)
		}
		// Re-stamp the cooldown now that the attempt finished: the stamp
		// taken before dispatch would already be expired after a slow
		// connect+apply cycle, allowing back-to-back retries.
		s.mu.Lock()
		s.deviceSeen[addr] = time.Now()
		s.mu.Unlock()
	}()
}

// isPayloadValueChange returns true if the D-Bus signal represents a
// PropertiesChanged event on the given path with a "Value" property update
// on the GattCharacteristic1 interface.
func isPayloadValueChange(sig *dbus.Signal, payloadPath dbus.ObjectPath) bool {
	if sig.Path != payloadPath || sig.Name != bluez.DbusProp+".PropertiesChanged" {
		return false
	}
	if len(sig.Body) < 2 {
		return false
	}
	iface, _ := sig.Body[0].(string)
	if iface != bluez.GattChrc {
		return false
	}
	changed, _ := sig.Body[1].(map[string]dbus.Variant)
	_, ok := changed["Value"]
	return ok
}
