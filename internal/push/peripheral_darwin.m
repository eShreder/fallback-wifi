#import <CoreBluetooth/CoreBluetooth.h>
#include "_cgo_export.h"
#include "peripheral_darwin.h"

@interface WifiPushDelegate : NSObject <CBPeripheralManagerDelegate>
@property (strong) CBPeripheralManager *manager;
@property (copy) NSString *serviceUUIDStr;
@property (copy) NSString *handshakeUUIDStr;
@property (copy) NSString *payloadUUIDStr;
@property (assign) BOOL shouldStop;
@property (strong) CBMutableCharacteristic *payloadChar;
@end

@implementation WifiPushDelegate

- (void)peripheralManagerDidUpdateState:(CBPeripheralManager *)peripheral {
    if (peripheral.state == CBManagerStatePoweredOn) {
        NSLog(@"[BLE] Bluetooth powered on");

        CBUUID *svcUUID = [CBUUID UUIDWithString:self.serviceUUIDStr];
        CBUUID *hsUUID = [CBUUID UUIDWithString:self.handshakeUUIDStr];
        CBUUID *plUUID = [CBUUID UUIDWithString:self.payloadUUIDStr];

        CBMutableCharacteristic *hsChar = [[CBMutableCharacteristic alloc]
            initWithType:hsUUID
            properties:CBCharacteristicPropertyWrite
            value:nil
            permissions:CBAttributePermissionsWriteable];

        CBMutableCharacteristic *plChar = [[CBMutableCharacteristic alloc]
            initWithType:plUUID
            properties:(CBCharacteristicPropertyRead | CBCharacteristicPropertyNotify)
            value:nil
            permissions:CBAttributePermissionsReadable];
        self.payloadChar = plChar;

        CBMutableService *service = [[CBMutableService alloc] initWithType:svcUUID primary:YES];
        service.characteristics = @[hsChar, plChar];
        [peripheral addService:service];
    } else {
        NSLog(@"[BLE] Unexpected Bluetooth state: %ld", (long)peripheral.state);
    }
}

- (void)peripheralManager:(CBPeripheralManager *)peripheral
            didAddService:(CBService *)service
                    error:(NSError *)error {
    if (error) {
        NSLog(@"[BLE] Error adding service: %@", error);
        return;
    }
    NSLog(@"[BLE] Service added, starting advertisement...");
    [peripheral startAdvertising:@{
        CBAdvertisementDataServiceUUIDsKey: @[[CBUUID UUIDWithString:self.serviceUUIDStr]],
        CBAdvertisementDataLocalNameKey: @"wifi-push"
    }];
}

- (void)peripheralManagerDidStartAdvertising:(CBPeripheralManager *)peripheral
                                       error:(NSError *)error {
    if (error) {
        NSLog(@"[BLE] Advertising error: %@", error);
    } else {
        NSLog(@"[BLE] Advertising! Waiting for Pi devices to connect...");
    }
}

- (void)peripheralManager:(CBPeripheralManager *)peripheral
    didReceiveWriteRequests:(NSArray<CBATTRequest *> *)requests {
    for (CBATTRequest *request in requests) {
        NSString *centralID = request.central.identifier.UUIDString;
        NSString *charUUID = request.characteristic.UUID.UUIDString.lowercaseString;
        NSString *hsUUID = self.handshakeUUIDStr.lowercaseString;

        if ([charUUID isEqualToString:hsUUID] || [hsUUID containsString:charUUID]) {
            NSData *data = request.value;
            int result = goOnHandshake(
                (char *)[centralID UTF8String],
                (void *)data.bytes,
                (int)data.length
            );

            if (result == 0) {
                [peripheral respondToRequest:request withResult:CBATTErrorSuccess];
            } else {
                [peripheral respondToRequest:request withResult:CBATTErrorUnlikelyError];
            }
        } else {
            [peripheral respondToRequest:request withResult:CBATTErrorSuccess];
        }
    }
}

- (void)peripheralManager:(CBPeripheralManager *)peripheral
    didReceiveReadRequest:(CBATTRequest *)request {
    NSString *centralID = request.central.identifier.UUIDString;

    int outLen = 0;
    void *data = goOnPayloadRead((char *)[centralID UTF8String], &outLen);

    if (data == NULL || outLen == 0) {
        [peripheral respondToRequest:request withResult:CBATTErrorAttributeNotFound];
        return;
    }

    request.value = [NSData dataWithBytesNoCopy:data length:outLen freeWhenDone:YES];
    [peripheral respondToRequest:request withResult:CBATTErrorSuccess];
}

@end

static WifiPushDelegate *delegate = nil;

void startPeripheral(const char *serviceUUID, const char *handshakeUUID,
                     const char *payloadUUID, int duration) {
    @autoreleasepool {
        delegate = [[WifiPushDelegate alloc] init];
        delegate.serviceUUIDStr = [NSString stringWithUTF8String:serviceUUID];
        delegate.handshakeUUIDStr = [NSString stringWithUTF8String:handshakeUUID];
        delegate.payloadUUIDStr = [NSString stringWithUTF8String:payloadUUID];
        delegate.shouldStop = NO;

        dispatch_queue_t queue = dispatch_queue_create("wifi-push-ble", DISPATCH_QUEUE_SERIAL);
        delegate.manager = [[CBPeripheralManager alloc] initWithDelegate:delegate queue:queue];

        NSRunLoop *runLoop = [NSRunLoop currentRunLoop];
        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:duration];
        while (!delegate.shouldStop && [deadline timeIntervalSinceNow] > 0) {
            [runLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:1.0]];
        }

        [delegate.manager stopAdvertising];
    }
}

void stopPeripheral(void) {
    if (delegate) {
        delegate.shouldStop = YES;
        [delegate.manager stopAdvertising];
    }
}

void notifyPayloadSubscribers(const void *data, int dataLen) {
    if (delegate && delegate.payloadChar && delegate.manager) {
        NSData *nsData = [NSData dataWithBytes:data length:dataLen];
        delegate.payloadChar.value = nsData;
        [delegate.manager updateValue:nsData
                    forCharacteristic:delegate.payloadChar
                 onSubscribedCentrals:nil];
    }
}
