//go:build darwin

package push

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework CoreBluetooth -framework Foundation
#include <stdlib.h>
#include "peripheral_darwin.h"
*/
import "C"

import (
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	darwinEncrypt   EncryptFunc
	darwinStore     sync.Map // centralID string -> []byte
	darwinRateLimit *handshakeRateLimit
)

//export goOnHandshake
func goOnHandshake(centralID *C.char, pubKey unsafe.Pointer, pubKeyLen C.int) C.int {
	id := C.GoString(centralID)
	key := C.GoBytes(pubKey, pubKeyLen)

	result := processHandshake(id, key, darwinRateLimit, darwinEncrypt)
	if result.blocked {
		fmt.Printf("[BLE] Rate limited central %s\n", id)
		return -1
	}
	if result.err != nil {
		fmt.Printf("[BLE] Handshake error from %s: %v\n", id, result.err)
		return -1
	}

	fmt.Printf("[BLE] Handshake from %s\n", id)
	darwinStore.Store(id, result.payload)

	// Notify subscribed centrals that payload is available.
	// Use C.CBytes to comply with CGo pointer passing rules.
	cdata := C.CBytes(result.payload)
	C.notifyPayloadSubscribers(cdata, C.int(len(result.payload)))
	C.free(cdata)

	return 0
}

//export goOnPayloadRead
func goOnPayloadRead(centralID *C.char, outLen *C.int) unsafe.Pointer {
	id := C.GoString(centralID)
	v, ok := darwinStore.LoadAndDelete(id)
	if !ok {
		fmt.Printf("[BLE] Read without handshake from %s\n", id)
		*outLen = 0
		return nil
	}
	data, ok := v.([]byte)
	if !ok {
		fmt.Printf("[BLE] Invalid payload type in store for %s: %T\n", id, v)
		*outLen = 0
		return nil
	}
	fmt.Printf("[BLE] Serving encrypted payload to %s (%dB)\n", id, len(data))
	*outLen = C.int(len(data))
	return C.CBytes(data)
}

// RunPeripheral starts a BLE peripheral on macOS via CoreBluetooth.
func RunPeripheral(serviceUUID, handshakeUUID, payloadUUID string, duration time.Duration, encrypt EncryptFunc) error {
	darwinEncrypt = encrypt
	darwinRateLimit = newHandshakeRateLimit()

	cService := C.CString(serviceUUID)
	defer C.free(unsafe.Pointer(cService))
	cHandshake := C.CString(handshakeUUID)
	defer C.free(unsafe.Pointer(cHandshake))
	cPayload := C.CString(payloadUUID)
	defer C.free(unsafe.Pointer(cPayload))

	fmt.Printf("[BLE] Broadcasting WiFi config for %v...\n", duration)
	fmt.Println("[BLE] Press Ctrl+C to stop early")

	// Handle Ctrl+C
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	done := make(chan struct{})
	go func() {
		C.startPeripheral(cService, cHandshake, cPayload, C.int(int(duration.Seconds())))
		close(done)
	}()

	select {
	case <-done:
	case <-sigCh:
		fmt.Println("\n[BLE] Interrupted")
		C.stopPeripheral()
	}

	fmt.Println("[BLE] Stopped advertising")
	return nil
}
