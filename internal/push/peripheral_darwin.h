#ifndef PERIPHERAL_DARWIN_H
#define PERIPHERAL_DARWIN_H

void startPeripheral(const char* serviceUUID, const char* handshakeUUID, const char* payloadUUID, int duration);
void stopPeripheral(void);
void notifyPayloadSubscribers(const void* data, int dataLen);

#endif
