package bluez

import (
	"fmt"

	"github.com/godbus/dbus/v5"
)

const (
	bluezBus = "org.bluez"
	dbusOM   = "org.freedesktop.DBus.ObjectManager"
)

// FindAdapter searches BlueZ managed objects for an adapter that exposes
// all of the given D-Bus interfaces. For a scanner, pass "org.bluez.Adapter1";
// for a peripheral, pass "org.bluez.GattManager1" and "org.bluez.LEAdvertisingManager1".
func FindAdapter(conn *dbus.Conn, requiredIfaces ...string) (dbus.ObjectPath, error) {
	obj := conn.Object(bluezBus, "/")
	var managed map[dbus.ObjectPath]map[string]map[string]dbus.Variant
	if err := obj.Call(dbusOM+".GetManagedObjects", 0).Store(&managed); err != nil {
		return "", fmt.Errorf("get managed objects: %w", err)
	}

	for path, ifaces := range managed {
		if hasAllIfaces(ifaces, requiredIfaces) {
			return path, nil
		}
	}
	return "", fmt.Errorf("no Bluetooth adapter found")
}

func hasAllIfaces(ifaces map[string]map[string]dbus.Variant, required []string) bool {
	for _, r := range required {
		if _, ok := ifaces[r]; !ok {
			return false
		}
	}
	return true
}
