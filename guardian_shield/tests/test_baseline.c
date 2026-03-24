#include "test_stubs.h"
#include "../engine/baseline.c"  // Include .c directly for host-side testing

#include <stdio.h>
#include <string.h>
#include <assert.h>

static int tests_run = 0;
static int tests_passed = 0;

#define CHECK(cond)                                                         \
    do {                                                                    \
        if(!(cond)) {                                                       \
            printf("  FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);     \
            return false;                                                   \
        }                                                                   \
    } while(0)

#define RUN_TEST(fn)                                          \
    do {                                                      \
        tests_run++;                                          \
        printf("%-50s", #fn " ...");                          \
        if(fn()) {                                            \
            printf("PASS\n");                                 \
            tests_passed++;                                   \
        }                                                     \
    } while(0)

// ── Tests ─────────────────────────────────────────────────────────────────

static bool test_alloc_free(void) {
    Baseline* bl = baseline_alloc();
    CHECK(bl != NULL);
    CHECK(!baseline_is_learning(bl));
    CHECK(!baseline_is_active(bl));
    baseline_free(bl);
    return true;
}

static bool test_learning_lifecycle(void) {
    Baseline* bl = baseline_alloc();
    furi_test_set_tick(1000);
    baseline_start_learning(bl);
    CHECK(baseline_is_learning(bl));
    CHECK(!baseline_is_active(bl));

    baseline_stop_learning(bl);
    CHECK(!baseline_is_learning(bl));
    CHECK(baseline_is_active(bl));

    baseline_free(bl);
    return true;
}

static bool test_learn_ssid(void) {
    Baseline* bl = baseline_alloc();
    furi_test_set_tick(1000);
    baseline_start_learning(bl);

    GuardianEvent ev = {0};
    strncpy(ev.ssid, "TestNetwork", sizeof(ev.ssid));
    baseline_learn(bl, &ev);

    baseline_stop_learning(bl);

    CHECK(!baseline_is_new_ssid(bl, "TestNetwork"));  // Known
    CHECK(baseline_is_new_ssid(bl, "UnknownNet"));    // New

    baseline_free(bl);
    return true;
}

static bool test_learn_mac(void) {
    Baseline* bl = baseline_alloc();
    furi_test_set_tick(1000);
    baseline_start_learning(bl);

    GuardianEvent ev = {0};
    ev.src_mac[0] = 0xAA;
    ev.src_mac[1] = 0xBB;
    ev.src_mac[2] = 0xCC;
    ev.src_mac[3] = 0x11;
    ev.src_mac[4] = 0x22;
    ev.src_mac[5] = 0x33;
    baseline_learn(bl, &ev);

    baseline_stop_learning(bl);

    uint8_t known_mac[6] = {0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33};
    uint8_t unknown_mac[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01};
    CHECK(!baseline_is_new_mac(bl, known_mac));   // Known
    CHECK(baseline_is_new_mac(bl, unknown_mac));  // New

    baseline_free(bl);
    return true;
}

static bool test_not_active_before_learning(void) {
    Baseline* bl = baseline_alloc();
    // Before learning, nothing is "new"
    CHECK(!baseline_is_new_ssid(bl, "Whatever"));
    uint8_t mac[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    CHECK(!baseline_is_new_mac(bl, mac));
    baseline_free(bl);
    return true;
}

static bool test_empty_ssid_ignored(void) {
    Baseline* bl = baseline_alloc();
    furi_test_set_tick(1000);
    baseline_start_learning(bl);

    GuardianEvent ev = {0};
    ev.ssid[0] = '\0';  // Empty SSID
    baseline_learn(bl, &ev);

    baseline_stop_learning(bl);
    CHECK(!baseline_is_new_ssid(bl, ""));  // Empty is never "new"

    baseline_free(bl);
    return true;
}

static bool test_zero_mac_ignored(void) {
    Baseline* bl = baseline_alloc();
    furi_test_set_tick(1000);
    baseline_start_learning(bl);

    GuardianEvent ev = {0};  // All-zero MAC
    baseline_learn(bl, &ev);

    baseline_stop_learning(bl);
    uint8_t zero[6] = {0};
    CHECK(!baseline_is_new_mac(bl, zero));  // Zero MAC is never "new"

    baseline_free(bl);
    return true;
}

static bool test_no_learn_after_stop(void) {
    Baseline* bl = baseline_alloc();
    furi_test_set_tick(1000);
    baseline_start_learning(bl);
    baseline_stop_learning(bl);

    // Try to learn after stop — should not record
    GuardianEvent ev = {0};
    strncpy(ev.ssid, "LateNetwork", sizeof(ev.ssid));
    baseline_learn(bl, &ev);

    CHECK(baseline_is_new_ssid(bl, "LateNetwork"));  // Still "new" — wasn't learned

    baseline_free(bl);
    return true;
}

static bool test_auto_expire(void) {
    Baseline* bl = baseline_alloc();
    furi_test_set_tick(1000);
    baseline_start_learning(bl);
    CHECK(baseline_is_learning(bl));

    // Fast-forward past learning duration
    furi_test_set_tick(1000 + 60001);
    CHECK(!baseline_is_learning(bl));
    CHECK(baseline_learning_remaining_sec(bl) == 0);

    baseline_free(bl);
    return true;
}

static bool test_reset(void) {
    Baseline* bl = baseline_alloc();
    furi_test_set_tick(1000);
    baseline_start_learning(bl);

    GuardianEvent ev = {0};
    strncpy(ev.ssid, "Net1", sizeof(ev.ssid));
    baseline_learn(bl, &ev);
    baseline_stop_learning(bl);

    // Reset clears everything
    baseline_reset(bl);
    CHECK(!baseline_is_active(bl));
    CHECK(!baseline_is_learning(bl));

    baseline_free(bl);
    return true;
}

// ── Main ──────────────────────────────────────────────────────────────────

int main(void) {
    printf("=== Baseline Tests ===\n\n");

    RUN_TEST(test_alloc_free);
    RUN_TEST(test_learning_lifecycle);
    RUN_TEST(test_learn_ssid);
    RUN_TEST(test_learn_mac);
    RUN_TEST(test_not_active_before_learning);
    RUN_TEST(test_empty_ssid_ignored);
    RUN_TEST(test_zero_mac_ignored);
    RUN_TEST(test_no_learn_after_stop);
    RUN_TEST(test_auto_expire);
    RUN_TEST(test_reset);

    printf("\n%d/%d tests passed.\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
