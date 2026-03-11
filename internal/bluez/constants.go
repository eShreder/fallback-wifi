package bluez

// D-Bus well-known names and interface strings shared across BLE packages.
const (
	BluezBus     = "org.bluez"
	DbusOM       = "org.freedesktop.DBus.ObjectManager"
	DbusProp     = "org.freedesktop.DBus.Properties"
	AdapterIface = "org.bluez.Adapter1"
	DeviceIface  = "org.bluez.Device1"
	GattChrc     = "org.bluez.GattCharacteristic1"
	GattMgr      = "org.bluez.GattManager1"
	LEAdvMgr     = "org.bluez.LEAdvertisingManager1"
	GattSvc      = "org.bluez.GattService1"
	LEAdv        = "org.bluez.LEAdvertisement1"
)
