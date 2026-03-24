/*
 * Host-side tests for the Marauder parser.
 *
 * Tests match the actual Marauder v1.11.0 serial output format:
 *   sniffprobe:      "-45 Ch: 6 Client: AA:BB:CC:DD:EE:FF Requesting: NetworkName"
 *   sniffdeauth:     "-40 Ch: 6 AA:BB:CC:DD:EE:FF -> 11:22:33:44:55:66"
 *   sniffpwnagotchi: "Pwnagotchi beacon detected!"
 */

#include "test_stubs.h"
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
        printf("%-50s", #fn " ...");                          \
        if(fn()) {                                            \
            printf("PASS\n");                                 \
            tests_passed++;                                   \
        }                                                     \
    } while(0)

// ── Probe tests ───────────────────────────────────────────────────────────────

static bool test_probe_with_ssid(void) {
    GuardianEvent ev;
    const char* line = "-45 Ch: 6 Client: A4:83:E7:11:22:33 Requesting: NETGEAR_5G_Guest";
    bool ok = marauder_parse_line(line, &ev, NULL);
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypeProbeBroadcast);  // no honeypot match
    CHECK(strcmp(ev.ssid, "NETGEAR_5G_Guest") == 0);
    CHECK(ev.src_mac[0] == 0xA4);
    CHECK(ev.src_mac[1] == 0x83);
    CHECK(ev.src_mac[2] == 0xE7);
    CHECK(ev.src_mac[3] == 0x11);
    CHECK(ev.src_mac[4] == 0x22);
    CHECK(ev.src_mac[5] == 0x33);
    CHECK(ev.rssi == -45);
    CHECK(ev.channel == 6);
    return true;
}

static bool test_probe_directed_honeypot_match(void) {
    GuardianEvent ev;
    const char* line = "-42 Ch: 11 Client: B4:A9:FC:00:11:22 Requesting: MyHoneypot";
    bool ok = marauder_parse_line(line, &ev, "MyHoneypot");
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypeProbeDirected);  // matches honeypot SSID
    CHECK(strcmp(ev.ssid, "MyHoneypot") == 0);
    CHECK(ev.src_mac[0] == 0xB4);
    CHECK(ev.rssi == -42);
    CHECK(ev.channel == 11);
    return true;
}

static bool test_probe_no_ssid(void) {
    GuardianEvent ev;
    // Some probe lines may have no "Requesting:" field
    const char* line = "-80 Ch: 1 Client: B4:A9:FC:00:11:22";
    bool ok = marauder_parse_line(line, &ev, "MyHoneypot");
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypeProbeBroadcast);
    CHECK(ev.ssid[0] == '\0');
    CHECK(ev.src_mac[0] == 0xB4);
    return true;
}

static bool test_probe_ssid_no_honeypot_match(void) {
    GuardianEvent ev;
    const char* line = "-55 Ch: 3 Client: 11:22:33:44:55:66 Requesting: SomeOtherNet";
    bool ok = marauder_parse_line(line, &ev, "MyHoneypot");
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypeProbeBroadcast);  // doesn't match honeypot
    CHECK(strcmp(ev.ssid, "SomeOtherNet") == 0);
    return true;
}

static bool test_probe_null_honeypot(void) {
    GuardianEvent ev;
    const char* line = "-60 Ch: 6 Client: AA:BB:CC:DD:EE:FF Requesting: TestNet";
    bool ok = marauder_parse_line(line, &ev, NULL);
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypeProbeBroadcast);
    CHECK(strcmp(ev.ssid, "TestNet") == 0);
    return true;
}

static bool test_probe_empty_honeypot(void) {
    GuardianEvent ev;
    const char* line = "-60 Ch: 6 Client: AA:BB:CC:DD:EE:FF Requesting: TestNet";
    bool ok = marauder_parse_line(line, &ev, "");
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypeProbeBroadcast);
    return true;
}

// ── Deauth tests ──────────────────────────────────────────────────────────────

static bool test_deauth_basic(void) {
    GuardianEvent ev;
    const char* line = "-40 Ch: 6 A4:83:E7:11:22:33 -> FF:FF:FF:FF:FF:FF";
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

static bool test_deauth_unicast(void) {
    GuardianEvent ev;
    const char* line = "-55 Ch: 11 DE:AD:BE:EF:00:01 -> 11:22:33:44:55:66";
    bool ok = marauder_parse_line(line, &ev, NULL);
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypeDeauth);
    CHECK(ev.src_mac[0] == 0xDE);
    CHECK(ev.dst_mac[0] == 0x11);
    CHECK(ev.dst_mac[5] == 0x66);
    CHECK(ev.channel == 11);
    return true;
}

// ── Pwnagotchi tests ──────────────────────────────────────────────────────────

static bool test_pwnagotchi(void) {
    GuardianEvent ev;
    const char* line = "Pwnagotchi beacon detected!";
    bool ok = marauder_parse_line(line, &ev, NULL);
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypePwnagotchi);
    CHECK(strcmp(ev.ssid, "Pwnagotchi") == 0);
    return true;
}

static bool test_pwnagotchi_partial_match(void) {
    GuardianEvent ev;
    // Any line starting with "Pwnagotchi" should match
    const char* line = "Pwnagotchi detected nearby";
    bool ok = marauder_parse_line(line, &ev, NULL);
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypePwnagotchi);
    return true;
}

// ── Beacon / Evil Twin tests ──────────────────────────────────────────────

static bool test_beacon_basic(void) {
    GuardianEvent ev;
    const char* line = "-55 Ch: 1 A4:83:E7:11:22:33 ESSID: SomeNetwork";
    bool ok = marauder_parse_line(line, &ev, NULL);
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypeBeacon);
    CHECK(strcmp(ev.ssid, "SomeNetwork") == 0);
    CHECK(ev.src_mac[0] == 0xA4);
    CHECK(ev.rssi == -55);
    CHECK(ev.channel == 1);
    return true;
}

static bool test_beacon_evil_twin(void) {
    GuardianEvent ev;
    const char* line = "-40 Ch: 6 DE:AD:BE:EF:00:01 ESSID: MyHoneypot";
    bool ok = marauder_parse_line(line, &ev, "MyHoneypot");
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypeEvilTwin);
    CHECK(strcmp(ev.ssid, "MyHoneypot") == 0);
    CHECK(ev.src_mac[0] == 0xDE);
    CHECK(ev.rssi == -40);
    return true;
}

static bool test_beacon_not_evil_twin(void) {
    GuardianEvent ev;
    const char* line = "-50 Ch: 11 AA:BB:CC:DD:EE:FF ESSID: OtherNetwork";
    bool ok = marauder_parse_line(line, &ev, "MyHoneypot");
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypeBeacon);  // Different SSID, not evil twin
    CHECK(strcmp(ev.ssid, "OtherNetwork") == 0);
    return true;
}

static bool test_beacon_no_honeypot(void) {
    GuardianEvent ev;
    const char* line = "-60 Ch: 3 11:22:33:44:55:66 ESSID: TestNet";
    bool ok = marauder_parse_line(line, &ev, NULL);
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypeBeacon);  // No honeypot → always beacon
    return true;
}

// ── Rejection tests ───────────────────────────────────────────────────────────

static bool test_ignore_non_event_lines(void) {
    GuardianEvent ev;
    CHECK(!marauder_parse_line("> sniffprobe", &ev, NULL));
    CHECK(!marauder_parse_line("Sniffing...", &ev, NULL));
    CHECK(!marauder_parse_line("", &ev, NULL));
    CHECK(!marauder_parse_line("Stopping...", &ev, NULL));
    CHECK(!marauder_parse_line("Started WiFi Scan", &ev, NULL));
    return true;
}

static bool test_null_inputs(void) {
    GuardianEvent ev;
    CHECK(!marauder_parse_line(NULL, &ev, NULL));
    CHECK(!marauder_parse_line("test", NULL, NULL));
    return true;
}

// ── Raw line preservation ─────────────────────────────────────────────────────

static bool test_raw_line_preserved(void) {
    GuardianEvent ev;
    const char* line = "-55 Ch: 6 Client: 11:22:33:44:55:66 Requesting: TestNet";
    bool ok = marauder_parse_line(line, &ev, NULL);
    CHECK(ok);
    CHECK(strncmp(ev.raw, line, sizeof(ev.raw) - 1) == 0);
    return true;
}

// ── Lowercase MAC handling ────────────────────────────────────────────────────

static bool test_lowercase_mac(void) {
    GuardianEvent ev;
    const char* line = "-45 Ch: 6 Client: a4:83:e7:11:22:33 Requesting: TestNet";
    bool ok = marauder_parse_line(line, &ev, NULL);
    CHECK(ok);
    CHECK(ev.src_mac[0] == 0xA4);
    CHECK(ev.src_mac[2] == 0xE7);
    return true;
}

// ── scanap format (discovery) ─────────────────────────────────────────────────

static bool test_scanap_basic(void) {
    GuardianEvent ev;
    const char* line = "Ch: 6 RSSI: -45 BSSID: AA:BB:CC:DD:EE:FF ESSID: MyNetwork";
    bool ok = marauder_parse_line(line, &ev, NULL);
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypeBeacon);
    CHECK(ev.rssi == -45);
    CHECK(ev.channel == 6);
    CHECK(ev.src_mac[0] == 0xAA);
    CHECK(ev.src_mac[5] == 0xFF);
    CHECK(strcmp(ev.ssid, "MyNetwork") == 0);
    return true;
}

static bool test_scanap_evil_twin(void) {
    GuardianEvent ev;
    const char* line = "Ch: 1 RSSI: -30 BSSID: 11:22:33:44:55:66 ESSID: FakeNet";
    bool ok = marauder_parse_line(line, &ev, "FakeNet");
    CHECK(ok);
    CHECK(ev.type == GuardianEventTypeEvilTwin);
    CHECK(strcmp(ev.ssid, "FakeNet") == 0);
    return true;
}

// ── Main ──────────────────────────────────────────────────────────────────────

int main(void) {
    printf("=== Marauder Parser Tests (v1.11.0 format) ===\n\n");

    // Probe tests
    RUN_TEST(test_probe_with_ssid);
    RUN_TEST(test_probe_directed_honeypot_match);
    RUN_TEST(test_probe_no_ssid);
    RUN_TEST(test_probe_ssid_no_honeypot_match);
    RUN_TEST(test_probe_null_honeypot);
    RUN_TEST(test_probe_empty_honeypot);

    // Deauth tests
    RUN_TEST(test_deauth_basic);
    RUN_TEST(test_deauth_unicast);

    // Pwnagotchi tests
    RUN_TEST(test_pwnagotchi);
    RUN_TEST(test_pwnagotchi_partial_match);

    // Beacon / Evil Twin tests
    RUN_TEST(test_beacon_basic);
    RUN_TEST(test_beacon_evil_twin);
    RUN_TEST(test_beacon_not_evil_twin);
    RUN_TEST(test_beacon_no_honeypot);

    // Rejection tests
    RUN_TEST(test_ignore_non_event_lines);
    RUN_TEST(test_null_inputs);

    // Other
    RUN_TEST(test_raw_line_preserved);
    RUN_TEST(test_lowercase_mac);
    RUN_TEST(test_scanap_basic);
    RUN_TEST(test_scanap_evil_twin);

    printf("\n%d/%d tests passed.\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
