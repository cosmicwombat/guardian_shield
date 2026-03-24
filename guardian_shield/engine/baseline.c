#include "baseline.h"

#include <string.h>
#include <stdlib.h>

// On Flipper: furi_get_tick() comes from <furi.h> via guardian_shield.h
// On host tests: furi_get_tick() is provided by test_stubs.h
#define GET_TICK() furi_get_tick()

#define BASELINE_MAX_SSIDS 32
#define BASELINE_MAX_MACS  64
#define BASELINE_LEARN_DURATION_MS 60000  // 60 seconds

struct Baseline {
    char known_ssids[BASELINE_MAX_SSIDS][33];
    uint8_t ssid_count;

    uint8_t known_macs[BASELINE_MAX_MACS][6];
    uint8_t mac_count;

    bool learning;
    bool active;  // true once learning phase has ended
    uint32_t learn_start_tick;
};

Baseline* baseline_alloc(void) {
    Baseline* bl = malloc(sizeof(Baseline));
    memset(bl, 0, sizeof(Baseline));
    return bl;
}

void baseline_free(Baseline* bl) {
    free(bl);
}

void baseline_reset(Baseline* bl) {
    memset(bl, 0, sizeof(Baseline));
}

void baseline_start_learning(Baseline* bl) {
    baseline_reset(bl);
    bl->learning = true;
    bl->learn_start_tick = GET_TICK();
}

void baseline_stop_learning(Baseline* bl) {
    bl->learning = false;
    bl->active = true;
}

bool baseline_is_learning(const Baseline* bl) {
    if(!bl->learning) return false;

    // Auto-stop after duration
    uint32_t elapsed = GET_TICK() - bl->learn_start_tick;
    if(elapsed >= BASELINE_LEARN_DURATION_MS) {
        // Can't modify const — caller should check and call stop_learning
        return false;
    }
    return true;
}

bool baseline_is_active(const Baseline* bl) {
    return bl->active;
}

uint32_t baseline_learning_remaining_sec(const Baseline* bl) {
    if(!bl->learning) return 0;
    uint32_t elapsed = GET_TICK() - bl->learn_start_tick;
    if(elapsed >= BASELINE_LEARN_DURATION_MS) return 0;
    return (BASELINE_LEARN_DURATION_MS - elapsed) / 1000;
}

// ── Learning ────────────────────────────────────────────────────────────────

static bool has_ssid(const Baseline* bl, const char* ssid) {
    for(uint8_t i = 0; i < bl->ssid_count; i++) {
        if(strcmp(bl->known_ssids[i], ssid) == 0) return true;
    }
    return false;
}

static bool has_mac(const Baseline* bl, const uint8_t mac[6]) {
    for(uint8_t i = 0; i < bl->mac_count; i++) {
        if(memcmp(bl->known_macs[i], mac, 6) == 0) return true;
    }
    return false;
}

void baseline_learn(Baseline* bl, const GuardianEvent* event) {
    if(!baseline_is_learning(bl)) return;

    // Learn SSID (if present and not empty)
    if(event->ssid[0] != '\0' && !has_ssid(bl, event->ssid)) {
        if(bl->ssid_count < BASELINE_MAX_SSIDS) {
            strncpy(bl->known_ssids[bl->ssid_count], event->ssid, 32);
            bl->known_ssids[bl->ssid_count][32] = '\0';
            bl->ssid_count++;
        }
    }

    // Learn MAC (if not all zeros)
    static const uint8_t zero_mac[6] = {0};
    if(memcmp(event->src_mac, zero_mac, 6) != 0 && !has_mac(bl, event->src_mac)) {
        if(bl->mac_count < BASELINE_MAX_MACS) {
            memcpy(bl->known_macs[bl->mac_count], event->src_mac, 6);
            bl->mac_count++;
        }
    }
}

// ── Query ─────────────────────────────────────────────────────────────────

bool baseline_is_new_ssid(const Baseline* bl, const char* ssid) {
    if(!bl->active) return false;
    if(!ssid || ssid[0] == '\0') return false;
    return !has_ssid(bl, ssid);
}

bool baseline_is_new_mac(const Baseline* bl, const uint8_t mac[6]) {
    if(!bl->active) return false;
    static const uint8_t zero_mac[6] = {0};
    if(memcmp(mac, zero_mac, 6) == 0) return false;
    return !has_mac(bl, mac);
}
