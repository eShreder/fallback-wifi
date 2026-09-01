// Package config holds shared constants for the wifi-push protocol.
package config

// BLE service and characteristic UUIDs.
const (
	ServiceUUID   = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
	HandshakeUUID = "a1b2c3d4-e5f6-7890-abcd-ef1234567892"
	PayloadUUID   = "a1b2c3d4-e5f6-7890-abcd-ef1234567891"
)

// Payload binary format sizes (bytes).
//
//	[32B mac_eph_pub][12B nonce][2B ct_len][ciphertext+GCM_tag][2B sig_len][signature]
const (
	X25519KeySize = 32
	GCMNonceSize  = 12
	LenFieldSize  = 2 // uint16 length prefix
	GCMTagSize    = 16

	// Derived offsets
	NonceOffset     = X25519KeySize                                                           // 32
	CtLenOffset     = NonceOffset + GCMNonceSize                                              // 44
	CiphertextStart = CtLenOffset + LenFieldSize                                              // 46
	MinPayloadSize  = X25519KeySize + GCMNonceSize + LenFieldSize + GCMTagSize + LenFieldSize // 64
)

// HKDF info string — bump version when changing key derivation.
const HKDFInfo = "wifi-push-v2"

// WiFi credential limits per IEEE 802.11 / WPA2.
// A PSK is either an 8–63 char passphrase or exactly 64 hex digits (raw key).
const (
	MaxSSIDLen   = 32
	MinPSKLen    = 8
	MaxPSKLen    = 63
	RawPSKHexLen = 64
)

// MaxSignatureSize is the upper bound for accepted signatures (RSA-4096 = 512B).
const MaxSignatureSize = 1024

// MaxPayloadSize is the upper bound for BLE payloads (16 KiB) to prevent memory exhaustion.
const MaxPayloadSize = 16 * 1024
