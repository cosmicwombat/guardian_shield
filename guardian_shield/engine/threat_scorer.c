#include "threat_scorer.h"

// Forward declaration — implemented in config/config_manager.c (Task 5)
extern bool whitelist_manager_check(const Whitelist* whitelist, const uint8_t mac[6]);

static int base_score_for_type(GuardianEventType type) {
    switch(type) {
    // WiFi
    case GuardianEventTypeBeacon:        return 10;
    case GuardianEventTypeProbeBroadcast: return 10;
    case GuardianEventTypeProbeDirected: return 35;
    case GuardianEventTypeProbeScan:     return 60;
    case GuardianEventTypeDeauth:        return 85;
    case GuardianEventTypePwnagotchi:    return 85;
    case GuardianEventTypeEvilTwin:     return 95;
    // Sub-GHz
    case GuardianEventTypeRfSignal:      return 15;
    case GuardianEventTypeRfJamming:     return 90;
    // BLE
    case GuardianEventTypeBleDevice:     return 5;
    case GuardianEventTypeBleAirTag:     return 70;
    case GuardianEventTypeBleSpam:       return 85;
    default:                             return 0;
    }
}

static int rssi_modifier(int8_t rssi) {
    if(rssi == 0) return 0;
    if(rssi > -30) return 30;
    if(rssi > -50) return 15;
    if(rssi > -70) return 0;
    return -10;
}

static int repeat_modifier(uint32_t count) {
    if(count >= 8) return 30;
    if(count >= 4) return 20;
    if(count >= 2) return 10;
    return 0;
}

static GuardianSeverity severity_from_score(int score) {
    if(score >= 75) return GuardianSeverityCritical;
    if(score >= 50) return GuardianSeverityHigh;
    if(score >= 25) return GuardianSeverityMedium;
    return GuardianSeverityLow;
}

void threat_scorer_score(
    GuardianEvent* event,
    MacTracker* tracker,
    const Whitelist* whitelist,
    const Baseline* baseline) {
    if(event->type == GuardianEventTypeConnectionLost || event->type == GuardianEventTypeSessionSummary) {
        event->score = 0;
        event->severity = GuardianSeverityNone;
        return;
    }

    if(whitelist && whitelist_manager_check(whitelist, event->src_mac)) {
        event->score = 0;
        event->severity = GuardianSeverityNone;
        return;
    }

    int score = base_score_for_type(event->type);
    score += rssi_modifier(event->rssi);

    if(tracker) {
        uint32_t repeats = mac_tracker_get_repeat_count(tracker, event->src_mac, event->timestamp);
        score += repeat_modifier(repeats);

        if(mac_tracker_has_cross_type(tracker, event->src_mac)) {
            score += 40;
        }
    }

    // Baseline modifier: new SSID or MAC after learning phase → suspicious
    if(baseline && baseline_is_active(baseline)) {
        if(baseline_is_new_mac(baseline, event->src_mac)) {
            score += 15;
        }
        if(baseline_is_new_ssid(baseline, event->ssid)) {
            score += 10;
        }
    }

    if(score < 0) score = 0;
    if(score > 100) score = 100;

    event->score = (uint16_t)score;
    event->severity = severity_from_score(score);
}
