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
}

// ValidateWifiConfig checks that the decrypted config has valid SSID and PSK.
func ValidateWifiConfig(cfg *WifiConfig) error {
	if err := config.ValidateSSID(cfg.SSID); err != nil {
		return fmt.Errorf("SSID: %w", err)
	}
	if err := config.ValidatePSK(cfg.PSK); err != nil {
		return fmt.Errorf("PSK: %w", err)
	}
	return nil
}

// DecryptAndVerify parses the binary payload, verifies signature, decrypts, and returns WiFi config.
//
// Payload format:
//
//	[32B mac_eph_pub][12B nonce][2B ct_len][ciphertext+GCM_tag][2B sig_len][signature]
func DecryptAndVerify(raw []byte, piPrivKey [32]byte, trustedKeys []keys.TrustedKey) (*WifiConfig, error) {
	// piPrivKey is by value — this zeroes our local copy only (defense-in-depth).
	// The caller is responsible for zeroing its own copy.
	defer func() {
		for i := range piPrivKey {
			piPrivKey[i] = 0
		}
	}()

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
	defer func() {
		for i := range aesKey {
			aesKey[i] = 0
		}
	}()

	plaintext, err := crypto.DecryptAESGCM(aesKey, nonce, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}

	var cfg WifiConfig
	if err := json.Unmarshal(plaintext, &cfg); err != nil {
		return nil, fmt.Errorf("parse config JSON: %w", err)
	}

	if err := ValidateWifiConfig(&cfg); err != nil {
		return nil, fmt.Errorf("invalid wifi config: %w", err)
	}

	return &cfg, nil
}
