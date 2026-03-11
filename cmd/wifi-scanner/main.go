package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"syscall"
	"time"

	"github.com/fallback-wifi/wifi-scanner/internal/ble"
	"github.com/fallback-wifi/wifi-scanner/internal/keys"
	"github.com/fallback-wifi/wifi-scanner/internal/wifi"
)

func main() {
	defaultKeysPath := defaultAuthorizedKeysPath()

	authorizedKeys := flag.String("authorized-keys", defaultKeysPath,
		"path to SSH authorized_keys file")
	scanInterval := flag.Int("scan-interval", 10,
		"seconds between BLE scans (1–300)")
	flag.Parse()

	// Validate scan-interval
	if *scanInterval < 1 || *scanInterval > 300 {
		fmt.Fprintln(os.Stderr, "Error: --scan-interval must be between 1 and 300 seconds")
		os.Exit(1)
	}

	// Env var overrides default (but not explicit flag)
	if envPath := os.Getenv("WIFI_PUSH_AUTHORIZED_KEYS"); envPath != "" && *authorizedKeys == defaultKeysPath {
		*authorizedKeys = envPath
	}

	if _, err := os.Stat(*authorizedKeys); os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "authorized_keys not found: %s\n", *authorizedKeys)
		os.Exit(1)
	}

	trustedKeys, err := keys.LoadAuthorizedKeys(*authorizedKeys)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to load keys: %v\n", err)
		os.Exit(1)
	}
	if len(trustedKeys) == 0 {
		fmt.Fprintln(os.Stderr, "No valid public keys found in authorized_keys")
		os.Exit(1)
	}
	fmt.Printf("[INIT] Loaded %d trusted key(s) from %s\n", len(trustedKeys), *authorizedKeys)

	scanner, err := ble.NewScanner(trustedKeys, &wifi.NmcliApplier{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to init BLE scanner: %v\n", err)
		os.Exit(1)
	}
	defer scanner.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := scanner.Run(ctx, time.Duration(*scanInterval) * time.Second); err != nil {
		fmt.Fprintf(os.Stderr, "Scanner error: %v\n", err)
		os.Exit(1)
	}
}

func defaultAuthorizedKeysPath() string {
	u, err := user.Current()
	if err != nil {
		return filepath.Join(os.Getenv("HOME"), ".ssh", "authorized_keys")
	}
	return filepath.Join(u.HomeDir, ".ssh", "authorized_keys")
}
