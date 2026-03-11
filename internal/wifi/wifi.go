package wifi

// WifiApplier applies WiFi credentials to connect to a network.
type WifiApplier interface {
	Apply(ssid, psk string) error
}
