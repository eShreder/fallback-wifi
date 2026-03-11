package ble

import (
	"testing"
)

func TestIsWifiConnectedGracefulFailure(t *testing.T) {
	// In CI/test environments without nmcli, isWifiConnected should return false.
	result := isWifiConnected()
	if result {
		t.Log("isWifiConnected returned true — WiFi present in test environment")
	}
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
			name:   "wlan-mon0 connected should not match monitor interface",
			output: "wlan-mon0:connected\n",
			want:   false,
		},
		{
			name:   "wlan0mon connected should not match monitor interface",
			output: "wlan0mon:connected\n",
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
			name:   "qualified connected state matches",
			output: "wlan0:connected (externally)\n",
			want:   true,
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
