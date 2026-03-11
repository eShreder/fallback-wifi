package push

// EncryptFunc encrypts WiFi credentials for a specific peer's ephemeral public key.
// Returns the full binary payload ready to be sent over BLE.
type EncryptFunc func(peerEphPubKey []byte) ([]byte, error)
