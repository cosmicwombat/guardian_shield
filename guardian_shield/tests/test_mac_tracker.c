#include "test_stubs.h"
#include "../engine/mac_tracker.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int tests_run = 0;
static int tests_passed = 0;

#define ASSERT(cond, msg) do { \
    tests_run++; \
    if(!(cond)) { \
        printf("FAIL: %s (line %d): %s\n", __func__, __LINE__, msg); \
    } else { \
        tests_passed++; \
    } \
} while(0)

static GuardianEvent make_probe(const uint8_t mac[6], const char* ssid, uint32_t ts) {
    GuardianEvent e = {0};
    e.type = GuardianEventTypeProbeBroadcast;
    memcpy(e.src_mac, mac, 6);
    if(ssid) strncpy(e.ssid, ssid, 32);
    e.timestamp = ts;
    e.rssi = -50;
    return e;
}

static void test_event_count_tracking(void) {
    MacTracker* t = mac_tracker_alloc();
    uint8_t mac1[] = {0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03};
    GuardianEvent e = make_probe(mac1, "TestNet", 1000);

    mac_tracker_update(t, &e);
    MacTrackerEntry* entry = mac_tracker_get_entry(t, mac1);
    ASSERT(entry != NULL, "should create entry for new MAC");
    ASSERT(entry->total_count == 1, "count should be 1 after first event");

    mac_tracker_update(t, &e);
    ASSERT(entry->total_count == 2, "count should be 2 after second event");

    mac_tracker_free(t);
}

static void test_probe_scan_detection(void) {
    MacTracker* t = mac_tracker_alloc();
    uint8_t mac1[] = {0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03};
    uint32_t ts = 1000;

    for(int i = 0; i < 5; i++) {
        char ssid[16];
        snprintf(ssid, sizeof(ssid), "Network_%d", i);
        GuardianEvent e = make_probe(mac1, ssid, ts + i);
        mac_tracker_update(t, &e);
    }
    MacTrackerEntry* entry = mac_tracker_get_entry(t, mac1);
    ASSERT(!entry->is_scanner, "5 SSIDs should not trigger PROBE_SCAN");

    GuardianEvent e6 = make_probe(mac1, "Network_5", ts + 5);
    mac_tracker_update(t, &e6);
    ASSERT(entry->is_scanner, "6 SSIDs in 10s should trigger PROBE_SCAN");

    mac_tracker_free(t);
}

static void test_probe_scan_window_expiry(void) {
    MacTracker* t = mac_tracker_alloc();
    uint8_t mac1[] = {0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03};

    for(int i = 0; i < 3; i++) {
        char ssid[16];
        snprintf(ssid, sizeof(ssid), "Net_%d", i);
        GuardianEvent e = make_probe(mac1, ssid, 0 + i);
        mac_tracker_update(t, &e);
    }

    for(int i = 3; i < 6; i++) {
        char ssid[16];
        snprintf(ssid, sizeof(ssid), "Net_%d", i);
        GuardianEvent e = make_probe(mac1, ssid, 20 + i);
        mac_tracker_update(t, &e);
    }

    MacTrackerEntry* entry = mac_tracker_get_entry(t, mac1);
    ASSERT(!entry->is_scanner, "SSIDs split across windows should not trigger");

    mac_tracker_free(t);
}

static void test_empty_ssid_excluded(void) {
    MacTracker* t = mac_tracker_alloc();
    uint8_t mac1[] = {0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03};

    for(int i = 0; i < 10; i++) {
        GuardianEvent e = make_probe(mac1, "", 1000 + i);
        mac_tracker_update(t, &e);
    }

    MacTrackerEntry* entry = mac_tracker_get_entry(t, mac1);
    ASSERT(!entry->is_scanner, "empty SSIDs should not count toward PROBE_SCAN");

    mac_tracker_free(t);
}

static void test_cross_type_detection(void) {
    MacTracker* t = mac_tracker_alloc();
    uint8_t mac1[] = {0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03};

    GuardianEvent e1 = make_probe(mac1, "Test", 1000);
    mac_tracker_update(t, &e1);

    GuardianEvent e2 = {0};
    e2.type = GuardianEventTypeDeauth;
    memcpy(e2.src_mac, mac1, 6);
    e2.timestamp = 1005;
    mac_tracker_update(t, &e2);

    MacTrackerEntry* entry = mac_tracker_get_entry(t, mac1);
    ASSERT(entry->type_flags > 1, "should have multiple type flags set");

    mac_tracker_free(t);
}

static void test_sticky_scanner_flag(void) {
    MacTracker* t = mac_tracker_alloc();
    uint8_t mac1[] = {0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03};

    for(int i = 0; i < 6; i++) {
        char ssid[16];
        snprintf(ssid, sizeof(ssid), "Net_%d", i);
        GuardianEvent e = make_probe(mac1, ssid, 1000 + i);
        mac_tracker_update(t, &e);
    }

    MacTrackerEntry* entry = mac_tracker_get_entry(t, mac1);
    ASSERT(entry->is_scanner, "should be marked as scanner");

    GuardianEvent late = make_probe(mac1, "LateNet", 9999);
    mac_tracker_update(t, &late);
    ASSERT(entry->is_scanner, "scanner flag should be sticky");

    mac_tracker_free(t);
}

int main(void) {
    printf("=== MAC Tracker Tests ===\n");
    test_event_count_tracking();
    test_probe_scan_detection();
    test_probe_scan_window_expiry();
    test_empty_ssid_excluded();
    test_cross_type_detection();
    test_sticky_scanner_flag();
    printf("\n%d/%d tests passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
