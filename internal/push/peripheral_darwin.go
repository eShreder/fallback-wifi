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
	darwinEncrypt EncryptFunc
	darwinStore   sync.Map // centralID string -> []byte
)

//export goOnHandshake
func goOnHandshake(centralID *C.char, pubKey unsafe.Pointer, pubKeyLen C.int) C.int {
	id := C.GoString(centralID)
	key := C.GoBytes(pubKey, pubKeyLen)

	if len(key) != 32 {
		fmt.Printf("[BLE] Invalid handshake from %s: %dB\n", id, len(key))
		return -1
	}

	fmt.Printf("[BLE] Handshake from %s\n", id)
	payload, err := darwinEncrypt(key)
	if err != nil {
		fmt.Printf("[BLE] Encryption error: %v\n", err)
		return -1
	}
	darwinStore.Store(id, payload)

	// Notify subscribed centrals that payload is available
	C.notifyPayloadSubscribers(unsafe.Pointer(&payload[0]), C.int(len(payload)))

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
