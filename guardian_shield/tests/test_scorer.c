#include "test_stubs.h"
#include "../engine/mac_tracker.h"
#include "../engine/threat_scorer.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

// Stub for whitelist_manager_check — real impl in Task 5
bool whitelist_manager_check(const Whitelist* whitelist, const uint8_t mac[6]) {
    (void)whitelist;
    (void)mac;
    return false;
}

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

static void test_base_severity(void) {
    MacTracker* t = mac_tracker_alloc();
    GuardianEvent e = {0};

    e.type = GuardianEventTypeBeacon;
    e.rssi = -60;
    threat_scorer_score(&e, t, NULL, NULL);
    ASSERT(e.severity == GuardianSeverityLow, "beacon should be LOW");
    ASSERT(e.score == 10, "beacon base score should be 10");

    memset(&e, 0, sizeof(e));
    e.type = GuardianEventTypeDeauth;
    e.rssi = -60;
    threat_scorer_score(&e, t, NULL, NULL);
    ASSERT(e.severity == GuardianSeverityCritical, "deauth should be CRITICAL");
    ASSERT(e.score == 85, "deauth base score should be 85");

    mac_tracker_free(t);
}

static void test_rssi_boost_close(void) {
    MacTracker* t = mac_tracker_alloc();
    GuardianEvent e = {0};
    e.type = GuardianEventTypeProbeBroadcast;
    e.rssi = -25;
    threat_scorer_score(&e, t, NULL, NULL);
    ASSERT(e.score == 40, "LOW(10) + RSSI_CLOSE(+30) = 40");
    mac_tracker_free(t);
}

static void test_rssi_reduction_far(void) {
    MacTracker* t = mac_tracker_alloc();
    GuardianEvent e = {0};
    e.type = GuardianEventTypeProbeBroadcast;
    e.rssi = -80;
    threat_scorer_score(&e, t, NULL, NULL);
    ASSERT(e.score == 0, "LOW(10) + RSSI_FAR(-10) = 0, clamped");
    mac_tracker_free(t);
}

static void test_score_clamp_to_100(void) {
    MacTracker* t = mac_tracker_alloc();
    GuardianEvent e = {0};
    e.type = GuardianEventTypeDeauth;
    e.rssi = -25;
    threat_scorer_score(&e, t, NULL, NULL);
    ASSERT(e.score == 100, "should clamp to 100");
    mac_tracker_free(t);
}

static void test_severity_from_final_score(void) {
    MacTracker* t = mac_tracker_alloc();
    GuardianEvent e = {0};
    e.type = GuardianEventTypeProbeDirected;
    e.rssi = -60;
    threat_scorer_score(&e, t, NULL, NULL);
    ASSERT(e.severity == GuardianSeverityMedium, "score 35 should be MEDIUM");
    mac_tracker_free(t);
}

static void test_connection_lost_not_scored(void) {
    MacTracker* t = mac_tracker_alloc();
    GuardianEvent e = {0};
    e.type = GuardianEventTypeConnectionLost;
    threat_scorer_score(&e, t, NULL, NULL);
    ASSERT(e.score == 0, "CONNECTION_LOST should have score 0");
    ASSERT(e.severity == GuardianSeverityNone, "CONNECTION_LOST should have no severity");
    mac_tracker_free(t);
}

int main(void) {
    printf("=== Threat Scorer Tests ===\n");
    test_base_severity();
    test_rssi_boost_close();
    test_rssi_reduction_far();
    test_score_clamp_to_100();
    test_severity_from_final_score();
    test_connection_lost_not_scored();
    printf("\n%d/%d tests passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
