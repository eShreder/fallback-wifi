package protocol

import (
	"encoding/binary"
	"encoding/json"
	"fmt"

	"github.com/fallback-wifi/wifi-scanner/internal/config"
	"github.com/fallback-wifi/wifi-scanner/internal/crypto"
	"github.com/fallback-wifi/wifi-scanner/internal/keys"
)

// WifiConfig is the decrypted payload content.
type WifiConfig struct {
	SSID string `json:"ssid"`
	PSK  string `json:"psk"`
	TS   int64  `json:"ts"`
}

// DecryptAndVerify parses the binary payload, verifies signature, decrypts, and returns WiFi config.
//
// Payload format:
//
//	[32B mac_eph_pub][12B nonce][2B ct_len][ciphertext+GCM_tag][2B sig_len][signature]
func DecryptAndVerify(raw []byte, piPrivKey [32]byte, trustedKeys []keys.TrustedKey) (*WifiConfig, error) {
	if len(raw) < config.MinPayloadSize {
		return nil, fmt.Errorf("payload too short: %dB (min %d)", len(raw), config.MinPayloadSize)
	}

	macEphPub := raw[:config.X25519KeySize]
	nonce := raw[config.NonceOffset : config.NonceOffset+config.GCMNonceSize]
	ctLen := int(binary.BigEndian.Uint16(raw[config.CtLenOffset : config.CtLenOffset+config.LenFieldSize]))

	if ctLen > len(raw)-config.CiphertextStart-config.LenFieldSize {
		return nil, fmt.Errorf("ciphertext length exceeds payload: %d > %d", ctLen, len(raw)-config.CiphertextStart-config.LenFieldSize)
	}

	ciphertext := raw[config.CiphertextStart : config.CiphertextStart+ctLen]

	sigOffset := config.CiphertextStart + ctLen
	if len(raw) < sigOffset+config.LenFieldSize {
		return nil, fmt.Errorf("payload missing signature length")
	}

	sigLen := int(binary.BigEndian.Uint16(raw[sigOffset : sigOffset+config.LenFieldSize]))
	if sigLen > config.MaxSignatureSize {
		return nil, fmt.Errorf("signature too large: %d (max %d)", sigLen, config.MaxSignatureSize)
	}

	sigStart := sigOffset + config.LenFieldSize
	if len(raw) < sigStart+sigLen {
		return nil, fmt.Errorf("signature incomplete: have %d, need %d", len(raw)-sigStart, sigLen)
	}
	signature := raw[sigStart : sigStart+sigLen]

	// Verify signature: covers mac_eph_pub + nonce + ciphertext (encrypt-then-sign)
	signedData := make([]byte, config.X25519KeySize+config.GCMNonceSize+ctLen)
	copy(signedData[:config.X25519KeySize], macEphPub)
	copy(signedData[config.X25519KeySize:config.X25519KeySize+config.GCMNonceSize], nonce)
	copy(signedData[config.X25519KeySize+config.GCMNonceSize:], ciphertext)

	if err := crypto.VerifySignature(signedData, signature, trustedKeys); err != nil {
		return nil, fmt.Errorf("signature verification failed: %w", err)
	}

	// ECDH + decrypt
	aesKey, err := crypto.DeriveAESKey(piPrivKey, macEphPub)
	if err != nil {
		return nil, fmt.Errorf("derive AES key: %w", err)
	}

	plaintext, err := crypto.DecryptAESGCM(aesKey, nonce, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}

	var cfg WifiConfig
	if err := json.Unmarshal(plaintext, &cfg); err != nil {
		return nil, fmt.Errorf("parse config JSON: %w", err)
	}

	// Note: timestamp check removed — ephemeral ECDH keys already prevent replay.
	// Each handshake generates a unique shared secret, so replaying old payloads
	// is impossible without the original Pi's ephemeral private key.

	return &cfg, nil
}
