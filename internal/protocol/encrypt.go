package protocol

import (
	"crypto"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"time"

	wcrypto "github.com/fallback-wifi/wifi-scanner/internal/crypto"
)

// EncryptPayload builds the encrypted+signed payload for a specific peer.
//
// Output format:
//
//	[32B mac_eph_pub][12B nonce][2B ct_len][ciphertext+GCM_tag][2B sig_len][signature]
//
// Signature covers: mac_eph_pub + nonce + ciphertext (encrypt-then-sign).
func EncryptPayload(ssid, psk string, signer crypto.Signer, peerEphPubKey []byte) ([]byte, error) {
	// Generate ephemeral X25519 keypair
	kp, err := wcrypto.GenerateECDHKeypair()
	if err != nil {
		return nil, err
	}

	// ECDH + HKDF → AES key
	aesKey, err := wcrypto.DeriveAESKey(kp.PrivateKey, peerEphPubKey)
	if err != nil {
		return nil, err
	}

	// Encrypt JSON payload
	plaintext, err := json.Marshal(struct {
		SSID string `json:"ssid"`
		PSK  string `json:"psk"`
		TS   int64  `json:"ts"`
	}{ssid, psk, time.Now().Unix()})
	if err != nil {
		return nil, fmt.Errorf("marshal payload: %w", err)
	}

	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	ciphertext, err := wcrypto.EncryptAESGCM(aesKey, nonce, plaintext)
	if err != nil {
		return nil, err
	}

	// Sign: mac_eph_pub + nonce + ciphertext (encrypt-then-sign)
	signedData := make([]byte, 32+12+len(ciphertext))
	copy(signedData[:32], kp.PublicKey[:])
	copy(signedData[32:44], nonce)
	copy(signedData[44:], ciphertext)

	signature, err := wcrypto.Sign(signer, signedData)
	if err != nil {
		return nil, fmt.Errorf("sign payload: %w", err)
	}

	// Build binary payload
	buf := make([]byte, 0, 32+12+2+len(ciphertext)+2+len(signature))
	buf = append(buf, kp.PublicKey[:]...)
	buf = append(buf, nonce...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(ciphertext)))
	buf = append(buf, ciphertext...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(signature)))
	buf = append(buf, signature...)

	return buf, nil
}
