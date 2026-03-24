#include "ble_scanner.h"
#include <furi.h>
#include <furi_hal.h>

// ── Constants ────────────────────────────────────────────────────────────────

#define BLE_WORKER_STACK_SIZE 2048
#define BLE_DWELL_TIME_MS     1500  // Cycle channels every 1.5s
#define BLE_RSSI_POLL_MS       200  // RSSI polling interval
#define BLE_RSSI_THRESHOLD   -75.0f // General BLE activity threshold (dBm)
#define BLE_SPAM_THRESHOLD   -50.0f // BLE spam/flood threshold (dBm)
#define BLE_SPAM_DURATION_MS  3000  // Sustained high RSSI = spam attack

typedef enum {
    BleEvtStop = (1 << 0),
    BleEvtStartScan = (1 << 1),
    BleEvtCycle = (1 << 2),
} BleEvtFlags;

// BLE advertising channels (37, 38, 39)
static const uint8_t ble_ad_channels[] = {37, 38, 39};
#define NUM_BLE_CHANNELS (sizeof(ble_ad_channels) / sizeof(ble_ad_channels[0]))

// ── Module struct ────────────────────────────────────────────────────────────

struct BleScanner {
    FuriThread* worker_thread;
    FuriTimer* cycle_timer;

    BleEventCallback event_cb;
    void* event_ctx;

    // Scanning state
    bool scanning_active;
    bool running;
    uint8_t current_channel_idx;

    // Spam detection
    uint32_t spam_start_tick;
    bool spam_detected;
};

// ── Timer callback ───────────────────────────────────────────────────────────

static void ble_cycle_timer_callback(void* context) {
    BleScanner* scanner = context;
    if(scanner->worker_thread) {
        furi_thread_flags_set(furi_thread_get_id(scanner->worker_thread), BleEvtCycle);
    }
}

// ── Worker thread ────────────────────────────────────────────────────────────
// ALL radio operations happen on this thread — no main-thread radio access.

static int32_t ble_scanner_worker(void* context) {
    BleScanner* scanner = context;

    while(true) {
        uint32_t flags = furi_thread_flags_wait(
            BleEvtStop | BleEvtStartScan | BleEvtCycle,
            FuriFlagWaitAny,
            scanner->scanning_active ? BLE_RSSI_POLL_MS : 500);

        if(!(flags & FuriFlagError) && (flags & BleEvtStop)) break;

        // Handle scan start request
        if(!(flags & FuriFlagError) && (flags & BleEvtStartScan)) {
            scanner->current_channel_idx = 0;
            furi_hal_bt_start_rx(ble_ad_channels[0]);
            scanner->scanning_active = true;
            scanner->spam_start_tick = 0;
            scanner->spam_detected = false;
        }

        if(!scanner->scanning_active) continue;

        // Handle channel cycling
        if(!(flags & FuriFlagError) && (flags & BleEvtCycle)) {
            furi_hal_bt_stop_rx();
            scanner->current_channel_idx =
                (scanner->current_channel_idx + 1) % NUM_BLE_CHANNELS;
            furi_hal_bt_start_rx(ble_ad_channels[scanner->current_channel_idx]);

            // Reset spam detection on channel change
            scanner->spam_start_tick = 0;
            scanner->spam_detected = false;
        }

        // Poll RSSI on current channel
        float rssi = furi_hal_bt_get_rssi();

        if(rssi > BLE_RSSI_THRESHOLD) {
            uint32_t now = furi_get_tick();
            uint8_t channel = ble_ad_channels[scanner->current_channel_idx];

            // Check for BLE spam (sustained high RSSI on advertising channel)
            if(rssi > BLE_SPAM_THRESHOLD) {
                if(scanner->spam_start_tick == 0) {
                    scanner->spam_start_tick = now;
                } else if(!scanner->spam_detected &&
                          (now - scanner->spam_start_tick) > BLE_SPAM_DURATION_MS) {
                    scanner->spam_detected = true;

                    if(scanner->event_cb) {
                        GuardianEvent evt = {0};
                        evt.type = GuardianEventTypeBleSpam;
                        evt.rssi = (int8_t)rssi;
                        evt.channel = channel;
                        evt.timestamp = now;
                        snprintf(evt.ble_name, sizeof(evt.ble_name), "BLE Spam");
                        snprintf(evt.ssid, sizeof(evt.ssid), "Ch%u FLOOD", channel);
                        scanner->event_cb(&evt, scanner->event_ctx);
                    }
                }
            } else {
                scanner->spam_start_tick = 0;
                scanner->spam_detected = false;
            }

            // Report BLE device activity (not during active spam — already reported)
            if(scanner->event_cb && !scanner->spam_detected) {
                GuardianEvent evt = {0};
                evt.type = GuardianEventTypeBleDevice;
                evt.rssi = (int8_t)rssi;
                evt.channel = channel;
                evt.timestamp = now;
                snprintf(evt.ssid, sizeof(evt.ssid), "BLE Ch%u", channel);
                scanner->event_cb(&evt, scanner->event_ctx);
            }
        } else {
            // RSSI below threshold — reset spam timer
            scanner->spam_start_tick = 0;
            scanner->spam_detected = false;
        }
    }

    // Cleanup: stop RX if it was active
    if(scanner->scanning_active) {
        furi_hal_bt_stop_rx();
        scanner->scanning_active = false;
    }

    return 0;
}

// ── Public API ───────────────────────────────────────────────────────────────

BleScanner* ble_scanner_alloc(void) {
    BleScanner* scanner = malloc(sizeof(BleScanner));
    memset(scanner, 0, sizeof(BleScanner));

    scanner->cycle_timer = furi_timer_alloc(
        ble_cycle_timer_callback, FuriTimerTypePeriodic, scanner);

    return scanner;
}

void ble_scanner_free(BleScanner* scanner) {
    if(scanner->running) {
        ble_scanner_stop(scanner);
    }
    furi_timer_free(scanner->cycle_timer);
    free(scanner);
}

void ble_scanner_set_event_callback(BleScanner* scanner, BleEventCallback cb, void* ctx) {
    scanner->event_cb = cb;
    scanner->event_ctx = ctx;
}

void ble_scanner_start(BleScanner* scanner) {
    if(scanner->running) return;

    scanner->worker_thread = furi_thread_alloc_ex(
        "GuardianBLE", BLE_WORKER_STACK_SIZE, ble_scanner_worker, scanner);
    furi_thread_start(scanner->worker_thread);

    scanner->running = true;
}

void ble_scanner_stop(BleScanner* scanner) {
    if(!scanner->running) return;

    furi_timer_stop(scanner->cycle_timer);
    scanner->scanning_active = false;

    furi_thread_flags_set(furi_thread_get_id(scanner->worker_thread), BleEvtStop);
    furi_thread_join(scanner->worker_thread);
    furi_thread_free(scanner->worker_thread);
    scanner->worker_thread = NULL;

    scanner->running = false;
}

// Scene-level: signal worker to start scanning (all radio ops on worker thread)
void ble_scanner_start_scanning(BleScanner* scanner) {
    if(!scanner->running) return;

    furi_thread_flags_set(furi_thread_get_id(scanner->worker_thread), BleEvtStartScan);
    furi_timer_start(scanner->cycle_timer, BLE_DWELL_TIME_MS);
}

// Scene-level: stop scanning without tearing down worker
void ble_scanner_stop_scanning(BleScanner* scanner) {
    furi_timer_stop(scanner->cycle_timer);
    scanner->scanning_active = false;
    // Worker will see scanning_active=false and stop polling
}
