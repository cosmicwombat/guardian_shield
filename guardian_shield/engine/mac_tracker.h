#pragma once

#include "guardian_shield.h"

#define MAC_TRACKER_MAX_ENTRIES 64
#define MAC_TRACKER_MAX_TIMESTAMPS 16
#define MAC_TRACKER_MAX_SSIDS 8
#define MAC_TRACKER_SCAN_WINDOW_SEC 10
#define MAC_TRACKER_SCAN_SSID_THRESHOLD 6
#define MAC_TRACKER_REPEAT_WINDOW_SEC 300

typedef struct {
    uint8_t mac[6];
    bool active;
    uint32_t total_count;
    uint8_t type_flags;  // Bitmask of GuardianEventType values seen
    bool is_scanner;     // Sticky PROBE_SCAN flag

    // Circular buffer of recent event timestamps
    uint32_t timestamps[MAC_TRACKER_MAX_TIMESTAMPS];
    uint8_t ts_head;
    uint8_t ts_count;

    // Recent probed SSIDs with timestamps for PROBE_SCAN detection
    struct {
        char ssid[33];
        uint32_t timestamp;
    } recent_ssids[MAC_TRACKER_MAX_SSIDS];
    uint8_t ssid_count;
} MacTrackerEntry;

typedef struct MacTracker MacTracker;

MacTracker* mac_tracker_alloc(void);
void mac_tracker_free(MacTracker* tracker);
void mac_tracker_reset(MacTracker* tracker);
void mac_tracker_update(MacTracker* tracker, GuardianEvent* event);
MacTrackerEntry* mac_tracker_get_entry(MacTracker* tracker, const uint8_t mac[6]);
uint32_t mac_tracker_get_repeat_count(MacTracker* tracker, const uint8_t mac[6], uint32_t now);
bool mac_tracker_has_cross_type(MacTracker* tracker, const uint8_t mac[6]);
uint32_t mac_tracker_get_unique_count(MacTracker* tracker);
