/*
 * Host-side tests for the Marauder parser.
 *
 * Strategy to avoid Flipper SDK dependencies:
 *   1. Include test_stubs.h which defines all needed types.
 *   2. Define GUARDIAN_SHIELD_H so that guardian_shield.h's include guard
 *      fires immediately (preventing the Flipper includes from being seen).
 *      guardian_shield.h uses #pragma once — on GCC/Clang #pragma once is
 *      keyed on the physical file path, so we cannot fake it with a macro.
 *      Instead we create a thin wrapper: we prevent marauder_parser.h from
 *      being processed by defining its guard too, then pull in marauder_parser.c
 *      after our stubs are in place.
 *   3. Include marauder_parser.c directly so the compiler sees our stubs
 *      instead of the Flipper headers.
 */

/* Step 1: bring in the stub types */
#include "test_stubs.h"

/*
 * Step 2: trick the compiler into skipping marauder_parser.h's transitive
 * Flipper includes.  We define a fake guardian_shield.h include path guard
 * that won't work for #pragma once — so instead we re-define the include by
 * providing the header contents inline via the stubs already included above,
 * and then we directly include the .c file.
 *
 * To prevent marauder_parser.h from being included a second time when we
 * #include the .c, we forward-declare the function prototype here so the
 * compiler is satisfied, and then we include a "shim" approach:
 * We define MARAUDER_PARSER_H_INCLUDED as a signal, but since marauder_parser.h
 * uses #pragma once (path-based), we just include the .c directly — the .c
 * includes marauder_parser.h which includes guardian_shield.h.  We cannot
 * prevent that chain with macros alone.
 *
 * Cleanest host-test approach: compile test_parser.c together with
 * marauder_parser.c, but supply replacement headers via -I ordering or
 * wrapper headers.  We use a local wrapper in the tests/ directory.
 */

/*
 * The above analysis shows the simplest solution is a local shim header.
 * We place a guardian_shield.h shim in this directory and let -I.. find the
 * real one for firmware builds.  But we don't want to create a file that
 * confuses ufbt.
 *
 * Final chosen approach (zero extra files):
 *   - Use the Makefile flag -I. so that tests/ is searched first.
 *   - Place a guardian_shield.h shim IN tests/ that just re-includes
 *     test_stubs.h.  That file will shadow the real guardian_shield.h when
 *     compiling tests.
 *
 * Since the Makefile uses -I.. (parent = guardian_shield/), we add -I.
 * (tests/) BEFORE -I.. so tests/guardian_shield.h wins.
 *
 * For this file we just include normally — the Makefile handles the -I order.
 */

#include "uart/marauder_parser.h"

#include <stdio.h>
#include <string.h>
#include <assert.h>

// ── Test helpers ──────────────────────────────────────────────────────────────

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
        printf("%-45s", #fn " ...");                          \
        if(fn()) {                                            \
            printf("PASS\n");                                 \
            tests_passed++;                                   \
        }                                                     \
    } while(0)

// ── Tests ─────────────────────────────────────────────────────────────────────

static bool test_parse_probe_request(void) {
    GuardianEvent ev;
    const char* line = "Probe: SSID: NETGEAR_5G_Guest SRC: A4:83:E7:11:22:33 RSSI: -42";
    bool ok = marauder_parse_line(line, &ev, "NETGEAR_5G_Guest");
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypeProbeDirected);
    CHECK(strcmp(ev.ssid, "NETGEAR_5G_Guest") == 0);
    CHECK(ev.src_mac[0] == 0xA4);
    CHECK(ev.src_mac[1] == 0x83);
    CHECK(ev.src_mac[2] == 0xE7);
    CHECK(ev.src_mac[3] == 0x11);
    CHECK(ev.src_mac[4] == 0x22);
    CHECK(ev.src_mac[5] == 0x33);
    CHECK(ev.rssi == -42);
    return true;
}

static bool test_parse_probe_broadcast(void) {
    GuardianEvent ev;
    /* Empty SSID => broadcast */
    const char* line = "Probe: SSID:  SRC: B4:A9:FC:00:11:22 RSSI: -80";
    bool ok = marauder_parse_line(line, &ev, "MyHoneypot");
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypeProbeBroadcast);
    CHECK(ev.ssid[0] == '\0' || strcmp(ev.ssid, "") == 0);
    return true;
}

static bool test_parse_deauth(void) {
    GuardianEvent ev;
    const char* line = "Deauth: SRC: A4:83:E7:11:22:33 DST: FF:FF:FF:FF:FF:FF RSSI: -40 Ch: 6";
    bool ok = marauder_parse_line(line, &ev, NULL);
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypeDeauth);
    CHECK(ev.src_mac[0] == 0xA4);
    CHECK(ev.src_mac[3] == 0x11);
    CHECK(ev.dst_mac[0] == 0xFF);
    CHECK(ev.dst_mac[5] == 0xFF);
    CHECK(ev.rssi == -40);
    CHECK(ev.channel == 6);
    return true;
}

static bool test_parse_beacon(void) {
    GuardianEvent ev;
    const char* line = "Beacon: SSID: CoffeeShop BSSID: DE:AD:BE:EF:00:01 Ch: 11 RSSI: -70";
    bool ok = marauder_parse_line(line, &ev, NULL);
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypeBeacon);
    CHECK(strcmp(ev.ssid, "CoffeeShop") == 0);
    CHECK(ev.src_mac[0] == 0xDE);
    CHECK(ev.src_mac[1] == 0xAD);
    CHECK(ev.src_mac[2] == 0xBE);
    CHECK(ev.src_mac[3] == 0xEF);
    CHECK(ev.src_mac[4] == 0x00);
    CHECK(ev.src_mac[5] == 0x01);
    CHECK(ev.channel == 11);
    CHECK(ev.rssi == -70);
    return true;
}

static bool test_parse_pwnagotchi(void) {
    GuardianEvent ev;
    const char* line = "Pwnagotchi: pwn-01 RSSI: -35 Ch: 1";
    bool ok = marauder_parse_line(line, &ev, NULL);
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypePwnagotchi);
    CHECK(strcmp(ev.ssid, "pwn-01") == 0);
    CHECK(ev.rssi == -35);
    CHECK(ev.channel == 1);
    return true;
}

static bool test_ignore_non_event_lines(void) {
    GuardianEvent ev;
    CHECK(!marauder_parse_line("> sniffprobe", &ev, NULL));
    CHECK(!marauder_parse_line("Sniffing...", &ev, NULL));
    CHECK(!marauder_parse_line("", &ev, NULL));
    CHECK(!marauder_parse_line("Stopping...", &ev, NULL));
    return true;
}

static bool test_raw_line_preserved(void) {
    GuardianEvent ev;
    const char* line = "Probe: SSID: TestNet SRC: 11:22:33:44:55:66 RSSI: -55";
    bool ok = marauder_parse_line(line, &ev, NULL);
    CHECK(ok);
    CHECK(strncmp(ev.raw, line, sizeof(ev.raw) - 1) == 0);
    return true;
}

// ── Main ──────────────────────────────────────────────────────────────────────

int main(void) {
    printf("=== Marauder Parser Tests ===\n");

    RUN_TEST(test_parse_probe_request);
    RUN_TEST(test_parse_probe_broadcast);
    RUN_TEST(test_parse_deauth);
    RUN_TEST(test_parse_beacon);
    RUN_TEST(test_parse_pwnagotchi);
    RUN_TEST(test_ignore_non_event_lines);
    RUN_TEST(test_raw_line_preserved);

    printf("\n%d/%d tests passed.\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
