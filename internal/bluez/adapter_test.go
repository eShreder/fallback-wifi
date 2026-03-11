package bluez

import (
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestHasAllIfaces(t *testing.T) {
	ifaces := map[string]map[string]dbus.Variant{
		"org.bluez.Adapter1":              {},
		"org.bluez.GattManager1":          {},
		"org.bluez.LEAdvertisingManager1": {},
	}

	tests := []struct {
		name     string
		required []string
		want     bool
	}{
		{"single present", []string{"org.bluez.Adapter1"}, true},
		{"two present", []string{"org.bluez.GattManager1", "org.bluez.LEAdvertisingManager1"}, true},
		{"all three present", []string{"org.bluez.Adapter1", "org.bluez.GattManager1", "org.bluez.LEAdvertisingManager1"}, true},
		{"one missing", []string{"org.bluez.Adapter1", "org.bluez.Missing1"}, false},
		{"single missing", []string{"org.bluez.NotHere"}, false},
		{"empty required", []string{}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := hasAllIfaces(ifaces, tt.required)
			if got != tt.want {
				t.Errorf("hasAllIfaces() = %v, want %v", got, tt.want)
			}
		})
	}
}
