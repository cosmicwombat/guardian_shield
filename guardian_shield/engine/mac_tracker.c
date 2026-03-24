#include "mac_tracker.h"
#include <string.h>
#include <stdlib.h>

struct MacTracker {
    MacTrackerEntry entries[MAC_TRACKER_MAX_ENTRIES];
};

MacTracker* mac_tracker_alloc(void) {
    MacTracker* tracker = malloc(sizeof(MacTracker));
    memset(tracker, 0, sizeof(MacTracker));
    return tracker;
}

void mac_tracker_free(MacTracker* tracker) {
    free(tracker);
}

void mac_tracker_reset(MacTracker* tracker) {
    memset(tracker->entries, 0, sizeof(tracker->entries));
}

static bool mac_equal(const uint8_t a[6], const uint8_t b[6]) {
    return memcmp(a, b, 6) == 0;
}

static bool mac_is_zero(const uint8_t mac[6]) {
    for(int i = 0; i < 6; i++) {
        if(mac[i] != 0) return false;
    }
    return true;
}

MacTrackerEntry* mac_tracker_get_entry(MacTracker* tracker, const uint8_t mac[6]) {
    for(int i = 0; i < MAC_TRACKER_MAX_ENTRIES; i++) {
        if(tracker->entries[i].active && mac_equal(tracker->entries[i].mac, mac)) {
            return &tracker->entries[i];
        }
    }
    return NULL;
}

static MacTrackerEntry* mac_tracker_get_or_create(MacTracker* tracker, const uint8_t mac[6]) {
    MacTrackerEntry* entry = mac_tracker_get_entry(tracker, mac);
    if(entry) return entry;

    for(int i = 0; i < MAC_TRACKER_MAX_ENTRIES; i++) {
        if(!tracker->entries[i].active) {
            entry = &tracker->entries[i];
            memset(entry, 0, sizeof(MacTrackerEntry));
            memcpy(entry->mac, mac, 6);
            entry->active = true;
            return entry;
        }
    }

    // Full — evict oldest (entry with lowest most-recent timestamp)
    uint32_t oldest_ts = UINT32_MAX;
    int oldest_idx = 0;
    for(int i = 0; i < MAC_TRACKER_MAX_ENTRIES; i++) {
        uint32_t latest = 0;
        for(int j = 0; j < tracker->entries[i].ts_count; j++) {
            if(tracker->entries[i].timestamps[j] > latest) {
                latest = tracker->entries[i].timestamps[j];
            }
        }
        if(latest < oldest_ts) {
            oldest_ts = latest;
            oldest_idx = i;
        }
    }
    entry = &tracker->entries[oldest_idx];
    memset(entry, 0, sizeof(MacTrackerEntry));
    memcpy(entry->mac, mac, 6);
    entry->active = true;
    return entry;
}

static void add_timestamp(MacTrackerEntry* entry, uint32_t ts) {
    entry->timestamps[entry->ts_head] = ts;
    entry->ts_head = (entry->ts_head + 1) % MAC_TRACKER_MAX_TIMESTAMPS;
    if(entry->ts_count < MAC_TRACKER_MAX_TIMESTAMPS) entry->ts_count++;
}

static void check_probe_scan(MacTrackerEntry* entry, const GuardianEvent* event) {
    if(entry->is_scanner) return;
    if(event->type != GuardianEventTypeProbeBroadcast && event->type != GuardianEventTypeProbeDirected) return;
    if(event->ssid[0] == '\0') return;

    uint32_t now = event->timestamp;

    bool found = false;
    for(int i = 0; i < entry->ssid_count; i++) {
        if(strcmp(entry->recent_ssids[i].ssid, event->ssid) == 0) {
            entry->recent_ssids[i].timestamp = now;
            found = true;
            break;
        }
    }

    if(!found) {
        int slot = entry->ssid_count;
        if(slot >= MAC_TRACKER_MAX_SSIDS) {
            uint32_t oldest = UINT32_MAX;
            slot = 0;
            for(int i = 0; i < MAC_TRACKER_MAX_SSIDS; i++) {
                if(entry->recent_ssids[i].timestamp < oldest) {
                    oldest = entry->recent_ssids[i].timestamp;
                    slot = i;
                }
            }
        } else {
            entry->ssid_count++;
        }
        strncpy(entry->recent_ssids[slot].ssid, event->ssid, 32);
        entry->recent_ssids[slot].ssid[32] = '\0';
        entry->recent_ssids[slot].timestamp = now;
    }

    int count = 0;
    for(int i = 0; i < entry->ssid_count; i++) {
        if(now - entry->recent_ssids[i].timestamp <= MAC_TRACKER_SCAN_WINDOW_SEC) {
            count++;
        }
    }

    if(count >= MAC_TRACKER_SCAN_SSID_THRESHOLD) {
        entry->is_scanner = true;
    }
}

void mac_tracker_update(MacTracker* tracker, GuardianEvent* event) {
    if(mac_is_zero(event->src_mac)) return;

    MacTrackerEntry* entry = mac_tracker_get_or_create(tracker, event->src_mac);

    entry->total_count++;
    entry->type_flags |= (1 << event->type);
    add_timestamp(entry, event->timestamp);

    check_probe_scan(entry, event);

    if(entry->is_scanner &&
       (event->type == GuardianEventTypeProbeBroadcast || event->type == GuardianEventTypeProbeDirected)) {
        event->type = GuardianEventTypeProbeScan;
    }
}

uint32_t mac_tracker_get_repeat_count(MacTracker* tracker, const uint8_t mac[6], uint32_t now) {
    MacTrackerEntry* entry = mac_tracker_get_entry(tracker, mac);
    if(!entry) return 0;

    uint32_t count = 0;
    for(int i = 0; i < entry->ts_count; i++) {
        if(now - entry->timestamps[i] <= MAC_TRACKER_REPEAT_WINDOW_SEC) {
            count++;
        }
    }
    return count;
}

bool mac_tracker_has_cross_type(MacTracker* tracker, const uint8_t mac[6]) {
    MacTrackerEntry* entry = mac_tracker_get_entry(tracker, mac);
    if(!entry) return false;
    return (entry->type_flags & (entry->type_flags - 1)) != 0;
}

uint32_t mac_tracker_get_unique_count(MacTracker* tracker) {
    uint32_t count = 0;
    for(int i = 0; i < MAC_TRACKER_MAX_ENTRIES; i++) {
        if(tracker->entries[i].active) count++;
    }
    return count;
}
