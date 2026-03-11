package wifi

import "testing"

func TestMaskSSID(t *testing.T) {
	tests := []struct {
		ssid string
		want string
	}{
		{"HomeNetwork", "Hom***"},
		{"AB", "***"},
		{"", "***"},
		{"ABCD", "ABC***"},
	}
	for _, tt := range tests {
		got := MaskSSID(tt.ssid)
		if got != tt.want {
			t.Errorf("MaskSSID(%q) = %q, want %q", tt.ssid, got, tt.want)
		}
	}
}
