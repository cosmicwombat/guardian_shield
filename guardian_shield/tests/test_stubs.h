#pragma once

/*
 * Minimal type stubs for host-side (gcc) testing.
 *
 * This header replicates the types from guardian_shield.h WITHOUT pulling in
 * any Flipper SDK headers.  Include this file BEFORE including any parser .c
 * files so that the Flipper includes are never reached.
 *
 * The trick: we define the include-guard macro that guardian_shield.h uses
 * (its #pragma once is file-path based, so we cannot fake it the usual way).
 * Instead, the test file includes marauder_parser.c directly (not .h) after
 * this file has already defined all the needed types.
 */

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

// ── Event types ───────────────────────────────────────────────────────────────

typedef enum {
    GuardianEventTypeBeacon = 0,
    GuardianEventTypeProbeBroadcast,
    GuardianEventTypeProbeDirected,
    GuardianEventTypeProbeScan,
    GuardianEventTypeDeauth,
    GuardianEventTypePwnagotchi,
    GuardianEventTypeEvilTwin,
    GuardianEventTypeRfSignal,
    GuardianEventTypeRfJamming,
    GuardianEventTypeBleDevice,
    GuardianEventTypeBleAirTag,
    GuardianEventTypeBleSpam,
    GuardianEventTypeConnectionLost,
    GuardianEventTypeSessionSummary,
    GuardianEventTypeCount,
} GuardianEventType;

// ── Severity ──────────────────────────────────────────────────────────────────

typedef enum {
    GuardianSeverityNone = -1,
    GuardianSeverityLow = 0,
    GuardianSeverityMedium,
    GuardianSeverityHigh,
    GuardianSeverityCritical,
    GuardianSeverityCount,
} GuardianSeverity;

// ── Event ─────────────────────────────────────────────────────────────────────

typedef struct {
    uint32_t id;
    GuardianEventType type;
    GuardianSeverity severity;
    uint16_t score;
    uint8_t src_mac[6];
    int8_t rssi;
    uint32_t timestamp;
    char ssid[33];
    uint8_t channel;
    uint8_t dst_mac[6];
    uint32_t frequency;
    char ble_name[16];
    uint16_t manufacturer_id;
    int8_t tx_power_adv;
    bool is_tracker;
    char raw[128];
} GuardianEvent;

// ── Flipper API stubs for host-side testing ──────────────────────────────────

__attribute__((unused)) static uint32_t _furi_test_tick = 0;
__attribute__((unused)) static inline uint32_t furi_get_tick(void) { return _furi_test_tick; }
__attribute__((unused)) static inline void furi_test_set_tick(uint32_t tick) { _furi_test_tick = tick; }
