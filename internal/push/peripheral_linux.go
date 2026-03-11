//go:build linux

package push

import (
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"

	"github.com/fallback-wifi/wifi-scanner/internal/bluez"
)

const (
	basePath      = "/org/wifi_push"
	svcPath       = "/org/wifi_push/svc0"
	handshakePath = "/org/wifi_push/svc0/chr0"
	payloadPath   = "/org/wifi_push/svc0/chr1"
	adPath        = "/org/wifi_push/ad0"
)

// advertisement implements LEAdvertisement1.
type advertisement struct {
	serviceUUID string
}

func (a *advertisement) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	if iface != bluez.LEAdv {
		return nil, nil
	}
	return map[string]dbus.Variant{
		"Type":        dbus.MakeVariant("peripheral"),
		"ServiceUUIDs": dbus.MakeVariant([]string{a.serviceUUID}),
		"LocalName":   dbus.MakeVariant("wifi-push"),
		"Includes":    dbus.MakeVariant([]string{"tx-power"}),
	}, nil
}

func (a *advertisement) Get(iface, prop string) (dbus.Variant, *dbus.Error) {
	props, _ := a.GetAll(iface)
	if v, ok := props[prop]; ok {
		return v, nil
	}
	return dbus.Variant{}, dbus.NewError("org.freedesktop.DBus.Error.UnknownProperty", nil)
}

func (a *advertisement) Release() *dbus.Error {
	return nil
}

// service implements GattService1 properties.
type service struct {
	uuid string
}

func (s *service) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	if iface != bluez.GattSvc {
		return nil, nil
	}
	return map[string]dbus.Variant{
		"UUID":    dbus.MakeVariant(s.uuid),
		"Primary": dbus.MakeVariant(true),
		"Characteristics": dbus.MakeVariant([]dbus.ObjectPath{
			dbus.ObjectPath(handshakePath),
			dbus.ObjectPath(payloadPath),
		}),
	}, nil
}

func (s *service) Get(iface, prop string) (dbus.Variant, *dbus.Error) {
	props, _ := s.GetAll(iface)
	if v, ok := props[prop]; ok {
		return v, nil
	}
	return dbus.Variant{}, dbus.NewError("org.freedesktop.DBus.Error.UnknownProperty", nil)
}

// handshakeCharacteristic handles Pi writing its ephemeral public key.
type handshakeCharacteristic struct {
	uuid      string
	encrypt   EncryptFunc
	store     *payloadStore
	rateLimit *handshakeRateLimit
	conn      *dbus.Conn // for emitting PropertiesChanged after payload write
}

type payloadStore struct {
	mu   sync.Mutex
	data []byte
}

func (c *handshakeCharacteristic) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	if iface != bluez.GattChrc {
		return nil, nil
	}
	return map[string]dbus.Variant{
		"Service": dbus.MakeVariant(dbus.ObjectPath(svcPath)),
		"UUID":    dbus.MakeVariant(c.uuid),
		"Flags":   dbus.MakeVariant([]string{"write"}),
	}, nil
}

func (c *handshakeCharacteristic) Get(iface, prop string) (dbus.Variant, *dbus.Error) {
	props, _ := c.GetAll(iface)
	if v, ok := props[prop]; ok {
		return v, nil
	}
	return dbus.Variant{}, dbus.NewError("org.freedesktop.DBus.Error.UnknownProperty", nil)
}

func deviceFromOptions(options map[string]dbus.Variant) string {
	if v, ok := options["device"]; ok {
		if path, ok := v.Value().(dbus.ObjectPath); ok {
			return string(path)
		}
	}
	return "unknown"
}

func (c *handshakeCharacteristic) WriteValue(value []byte, options map[string]dbus.Variant) *dbus.Error {
	device := deviceFromOptions(options)

	result := processHandshake(device, value, c.rateLimit, c.encrypt)
	if result.blocked {
		fmt.Printf("[BLE] Rate limited device %s\n", device)
		return dbus.NewError("org.bluez.Error.NotPermitted", nil)
	}
	if result.err != nil {
		fmt.Printf("[BLE] Handshake error from %s: %v\n", device, result.err)
		if result.payload == nil && len(value) != 32 {
			return dbus.NewError("org.bluez.Error.InvalidValueLength", nil)
		}
		return dbus.NewError("org.bluez.Error.Failed", []interface{}{"internal error"})
	}
	fmt.Println("[BLE] Handshake received")

	c.store.mu.Lock()
	c.store.data = result.payload
	c.store.mu.Unlock()

	// Emit PropertiesChanged so BlueZ sends a BLE notification to the central
	if c.conn != nil {
		if err := c.conn.Emit(dbus.ObjectPath(payloadPath),
			bluez.DbusProp+".PropertiesChanged",
			bluez.GattChrc,
			map[string]dbus.Variant{"Value": dbus.MakeVariant(result.payload)},
			[]string{}); err != nil {
			fmt.Printf("[BLE] PropertiesChanged emit error: %v\n", err)
		}
	}
	return nil
}

// payloadCharacteristic serves the encrypted payload to Pi.
type payloadCharacteristic struct {
	uuid  string
	store *payloadStore
}

func (c *payloadCharacteristic) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	if iface != bluez.GattChrc {
		return nil, nil
	}
	return map[string]dbus.Variant{
		"Service": dbus.MakeVariant(dbus.ObjectPath(svcPath)),
		"UUID":    dbus.MakeVariant(c.uuid),
		"Flags":   dbus.MakeVariant([]string{"read", "notify"}),
	}, nil
}

func (c *payloadCharacteristic) Get(iface, prop string) (dbus.Variant, *dbus.Error) {
	props, _ := c.GetAll(iface)
	if v, ok := props[prop]; ok {
		return v, nil
	}
	return dbus.Variant{}, dbus.NewError("org.freedesktop.DBus.Error.UnknownProperty", nil)
}

func (c *payloadCharacteristic) StartNotify() *dbus.Error {
	return nil
}

func (c *payloadCharacteristic) StopNotify() *dbus.Error {
	return nil
}

func (c *payloadCharacteristic) ReadValue(options map[string]dbus.Variant) ([]byte, *dbus.Error) {
	c.store.mu.Lock()
	data := c.store.data
	c.store.data = nil
	c.store.mu.Unlock()
	if data == nil {
		fmt.Println("[BLE] Read without handshake")
		return []byte{}, nil
	}
	fmt.Printf("[BLE] Serving encrypted payload (%dB)\n", len(data))
	return data, nil
}

// application implements ObjectManager for BlueZ GATT registration.
type application struct {
	svc       *service
	hsChrc    *handshakeCharacteristic
	plChrc    *payloadCharacteristic
	ad        *advertisement
}

func (a *application) GetManagedObjects() (map[dbus.ObjectPath]map[string]map[string]dbus.Variant, *dbus.Error) {
	svcProps, _ := a.svc.GetAll(bluez.GattSvc)
	hsProps, _ := a.hsChrc.GetAll(bluez.GattChrc)
	plProps, _ := a.plChrc.GetAll(bluez.GattChrc)

	return map[dbus.ObjectPath]map[string]map[string]dbus.Variant{
		dbus.ObjectPath(svcPath):       {bluez.GattSvc: svcProps},
		dbus.ObjectPath(handshakePath): {bluez.GattChrc: hsProps},
		dbus.ObjectPath(payloadPath):   {bluez.GattChrc: plProps},
	}, nil
}

// empty introspection to satisfy BlueZ introspection queries
const introspectXML = `<node>
  <interface name="org.freedesktop.DBus.ObjectManager">
    <method name="GetManagedObjects">
      <arg type="a{oa{sa{sv}}}" direction="out"/>
    </method>
  </interface>
</node>`

const chrcIntrospectXML = `<node>
  <interface name="org.bluez.GattCharacteristic1">
    <method name="ReadValue">
      <arg type="a{sv}" direction="in"/>
      <arg type="ay" direction="out"/>
    </method>
    <method name="WriteValue">
      <arg type="ay" direction="in"/>
      <arg type="a{sv}" direction="in"/>
    </method>
    <method name="StartNotify"/>
    <method name="StopNotify"/>
  </interface>
</node>`

// RunPeripheral starts a BLE peripheral on Linux via BlueZ D-Bus.
func RunPeripheral(serviceUUID, handshakeUUID, payloadUUID string, duration time.Duration, encrypt EncryptFunc) error {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return fmt.Errorf("connect system bus: %w", err)
	}
	defer conn.Close()

	adapterPath, err := bluez.FindAdapter(conn, bluez.GattMgr, bluez.LEAdvMgr)
	if err != nil {
		return err
	}

	store := &payloadStore{}

	svc := &service{uuid: serviceUUID}
	hsChrc := &handshakeCharacteristic{uuid: handshakeUUID, encrypt: encrypt, store: store, rateLimit: newHandshakeRateLimit(), conn: conn}
	plChrc := &payloadCharacteristic{uuid: payloadUUID, store: store}
	ad := &advertisement{serviceUUID: serviceUUID}
	app := &application{svc: svc, hsChrc: hsChrc, plChrc: plChrc, ad: ad}

	// Export objects on D-Bus
	for _, exp := range []struct {
		obj  interface{}
		path dbus.ObjectPath
		iface string
	}{
		{app, basePath, bluez.DbusOM},
		{introspect.Introspectable(introspectXML), basePath, "org.freedesktop.DBus.Introspectable"},
		{svc, svcPath, bluez.DbusProp},
		{hsChrc, handshakePath, bluez.GattChrc},
		{hsChrc, handshakePath, bluez.DbusProp},
		{introspect.Introspectable(chrcIntrospectXML), handshakePath, "org.freedesktop.DBus.Introspectable"},
		{plChrc, payloadPath, bluez.GattChrc},
		{plChrc, payloadPath, bluez.DbusProp},
		{introspect.Introspectable(chrcIntrospectXML), payloadPath, "org.freedesktop.DBus.Introspectable"},
		{ad, adPath, bluez.LEAdv},
		{ad, adPath, bluez.DbusProp},
	} {
		if err := conn.Export(exp.obj, exp.path, exp.iface); err != nil {
			return fmt.Errorf("export %s on %s: %w", exp.iface, exp.path, err)
		}
	}

	// Register GATT application
	gattMgr := conn.Object(bluez.BluezBus, adapterPath)
	call := gattMgr.Call(bluez.GattMgr+".RegisterApplication", 0,
		dbus.ObjectPath(basePath), map[string]dbus.Variant{})
	if call.Err != nil {
		return fmt.Errorf("register GATT application: %w", call.Err)
	}
	fmt.Println("[BLE] GATT registered")

	// Register advertisement
	advMgr := conn.Object(bluez.BluezBus, adapterPath)
	call = advMgr.Call(bluez.LEAdvMgr+".RegisterAdvertisement", 0,
		dbus.ObjectPath(adPath), map[string]dbus.Variant{})
	if call.Err != nil {
		return fmt.Errorf("register advertisement: %w", call.Err)
	}
	fmt.Println("[BLE] Advertising! Waiting for Pi devices...")

	fmt.Printf("[BLE] Broadcasting for %v...\n", duration)

	// Wait for duration or interrupt
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case <-time.After(duration):
	case sig := <-sigCh:
		fmt.Printf("\n[BLE] Got %v\n", sig)
	}
	signal.Stop(sigCh)

	// Cleanup
	if err := advMgr.Call(bluez.LEAdvMgr+".UnregisterAdvertisement", 0, dbus.ObjectPath(adPath)).Err; err != nil {
		fmt.Printf("[BLE] Unregister advertisement warning: %v\n", err)
	}
	if err := gattMgr.Call(bluez.GattMgr+".UnregisterApplication", 0, dbus.ObjectPath(basePath)).Err; err != nil {
		fmt.Printf("[BLE] Unregister application warning: %v\n", err)
	}
	fmt.Println("[BLE] Stopped")

	return nil
}
