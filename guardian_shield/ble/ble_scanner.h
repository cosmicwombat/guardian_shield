#pragma once

#include "guardian_shield.h"

typedef struct BleScanner BleScanner;

typedef void (*BleEventCallback)(GuardianEvent* event, void* context);

BleScanner* ble_scanner_alloc(void);
void ble_scanner_free(BleScanner* scanner);

void ble_scanner_set_event_callback(BleScanner* scanner, BleEventCallback cb, void* ctx);

void ble_scanner_start(BleScanner* scanner);
void ble_scanner_stop(BleScanner* scanner);

// Scene-level: start/stop channel scanning without tearing down worker
void ble_scanner_start_scanning(BleScanner* scanner);
void ble_scanner_stop_scanning(BleScanner* scanner);
