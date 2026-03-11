package ble

import (
	"testing"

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
