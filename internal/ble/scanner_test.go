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
			name:   "state with extra text not exact match",
			output: "wlan0:connected (externally)\n",
			want:   false,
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

