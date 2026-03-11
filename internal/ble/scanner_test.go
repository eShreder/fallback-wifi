package ble

import (
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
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
				Name: dbusProp + ".PropertiesChanged",
				Body: []interface{}{
					gattChrcIface,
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
				Name: dbusProp + ".PropertiesChanged",
				Body: []interface{}{
					gattChrcIface,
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
					gattChrcIface,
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
				Name: dbusProp + ".PropertiesChanged",
				Body: []interface{}{
					deviceIface,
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
				Name: dbusProp + ".PropertiesChanged",
				Body: []interface{}{
					gattChrcIface,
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
				Name: dbusProp + ".PropertiesChanged",
				Body: []interface{}{},
			},
			want: false,
		},
		{
			name: "body too short",
			sig: &dbus.Signal{
				Path: payloadPath,
				Name: dbusProp + ".PropertiesChanged",
				Body: []interface{}{gattChrcIface},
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

func TestConnectTimeoutConstant(t *testing.T) {
	if connectTimeout != 30*time.Second {
		t.Errorf("connectTimeout = %v, want 30s", connectTimeout)
	}
}

func TestIsWifiConnectedGracefulFailure(t *testing.T) {
	// When nmcli is not available or fails, isWifiConnected should return false
	// (not hang or panic). This also exercises the CommandContext timeout path
	// since the function now uses exec.CommandContext with a 10s timeout.
	result := isWifiConnected()
	// In CI/test environments without nmcli, this should return false gracefully.
	// We can't assert true/false since it depends on the environment,
	// but we verify it doesn't panic or hang.
	_ = result
}

