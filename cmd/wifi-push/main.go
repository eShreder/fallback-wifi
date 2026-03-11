package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/fallback-wifi/wifi-scanner/internal/config"
	"github.com/fallback-wifi/wifi-scanner/internal/keys"
	"github.com/fallback-wifi/wifi-scanner/internal/protocol"
	"github.com/fallback-wifi/wifi-scanner/internal/push"

	"golang.org/x/term"
)

func main() {
	defaultKey := filepath.Join(os.Getenv("HOME"), ".ssh", "id_rsa")

	ssid := flag.String("ssid", "", "WiFi SSID (required)")
	password := flag.String("password", "", "WiFi password (or set WIFI_PUSH_PASSWORD env var)")
	keyPath := flag.String("key", defaultKey, "path to SSH private key")
	duration := flag.Int("duration", 120, "broadcast duration in seconds (10–3600)")
	flag.Parse()

	// Validate SSID
	if *ssid == "" {
		fmt.Fprintln(os.Stderr, "Error: --ssid is required")
		flag.Usage()
		os.Exit(1)
	}
	if err := config.ValidateSSID(*ssid); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Validate duration
	if *duration < 10 || *duration > 3600 {
		fmt.Fprintln(os.Stderr, "Error: --duration must be between 10 and 3600 seconds")
		os.Exit(1)
	}

	// Resolve password
	// NOTE: pwd is a Go string and thus immutable/non-zeroable in memory.
	// The GC may copy it, and we cannot reliably clear it. This is a known
	// limitation of Go for in-memory secret handling. For higher assurance,
	// consider passing credentials via file descriptor or keyring.
	pwd := *password
	if pwd == "" {
		pwd = os.Getenv("WIFI_PUSH_PASSWORD")
	}
	if pwd == "" {
		fmt.Print("WiFi password: ")
		pwdBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading password: %v\n", err)
			os.Exit(1)
		}
		pwd = string(pwdBytes)
		// Clear password bytes from memory
		for i := range pwdBytes {
			pwdBytes[i] = 0
		}
	}
	if pwd == "" {
		fmt.Fprintln(os.Stderr, "WiFi password is required")
		os.Exit(1)
	}

	// Validate PSK
	if err := config.ValidatePSK(pwd); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Signal handling for graceful shutdown during setup
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Load private key
	if _, err := os.Stat(*keyPath); os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "Private key not found: %s\n", *keyPath)
		os.Exit(1)
	}

	signer, err := keys.LoadPrivateKey(*keyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to load private key: %v\n", err)
		os.Exit(1)
	}

	// Check if cancelled during setup
	if ctx.Err() != nil {
		fmt.Fprintln(os.Stderr, "Interrupted during setup")
		os.Exit(1)
	}

	fmt.Printf("[PUSH] SSID: %s\n", *ssid)
	fmt.Println("[PUSH] Encrypted ECDH + AES-256-GCM, signed with SSH key")

	encryptFn := func(peerPubKey []byte) ([]byte, error) {
		return protocol.EncryptPayload(*ssid, pwd, signer, peerPubKey)
	}

	// Release signal handling so RunPeripheral can register its own handler
	stop()

	if err := push.RunPeripheral(config.ServiceUUID, config.HandshakeUUID, config.PayloadUUID,
		time.Duration(*duration)*time.Second, encryptFn); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
