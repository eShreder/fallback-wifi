package bluez

import "testing"

func TestConstantsNotEmpty(t *testing.T) {
	constants := map[string]string{
		"BluezBus":     BluezBus,
		"DbusOM":       DbusOM,
		"DbusProp":     DbusProp,
		"AdapterIface": AdapterIface,
		"DeviceIface":  DeviceIface,
		"GattChrc":     GattChrc,
		"GattMgr":      GattMgr,
		"LEAdvMgr":     LEAdvMgr,
		"GattSvc":      GattSvc,
		"LEAdv":        LEAdv,
	}
	for name, val := range constants {
		if val == "" {
			t.Errorf("%s is empty", name)
		}
	}
}

func TestConstantValues(t *testing.T) {
	if BluezBus != "org.bluez" {
		t.Errorf("BluezBus = %q, want %q", BluezBus, "org.bluez")
	}
	if DbusOM != "org.freedesktop.DBus.ObjectManager" {
		t.Errorf("DbusOM = %q, want %q", DbusOM, "org.freedesktop.DBus.ObjectManager")
	}
	if DbusProp != "org.freedesktop.DBus.Properties" {
		t.Errorf("DbusProp = %q, want %q", DbusProp, "org.freedesktop.DBus.Properties")
	}
	if AdapterIface != "org.bluez.Adapter1" {
		t.Errorf("AdapterIface = %q, want %q", AdapterIface, "org.bluez.Adapter1")
	}
	if DeviceIface != "org.bluez.Device1" {
		t.Errorf("DeviceIface = %q, want %q", DeviceIface, "org.bluez.Device1")
	}
}
