package wifi

import "context"

// WifiApplier applies WiFi credentials to connect to a network.
// The context is used for cancellation (e.g. daemon shutdown); each
// underlying operation applies its own bounded timeout on top of it.
type WifiApplier interface {
	Apply(ctx context.Context, ssid, psk string) error
}
