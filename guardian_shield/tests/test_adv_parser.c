/*
 * Host-side tests for the BLE advertisement LTV parser.
 */

#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>

// Include the implementation directly
#include "../ble/adv_parser.c"

// ── Test framework ───────────────────────────────────────────────────────────

static int tests_run = 0;
static int tests_passed = 0;

#define CHECK(cond) do { if(!(cond)) { \
    printf("  FAIL at line %d: %s\n", __LINE__, #cond); return false; } } while(0)

#define RUN_TEST(fn) do { \
    tests_run++; \
    printf("%-50s", #fn " ..."); \
    if(fn()) { tests_passed++; printf("PASS\n"); } \
    else { printf("FAILED\n"); } } while(0)

// ── Tests ────────────────────────────────────────────────────────────────────

static bool test_empty_payload(void) {
    BleAdvData adv;
    CHECK(!adv_parser_parse(NULL, 0, &adv));
    CHECK(!adv_parser_parse((uint8_t[]){0}, 0, &adv));
    return true;
}

static bool test_complete_local_name(void) {
    // AD: len=7, type=0x09 (Complete Local Name), "MyDev"
    uint8_t data[] = {6, 0x09, 'M', 'y', 'D', 'e', 'v'};
    BleAdvData adv;
    CHECK(adv_parser_parse(data, sizeof(data), &adv));
    CHECK(strcmp(adv.device_name, "MyDev") == 0);
    CHECK(adv.tx_power == 0x7F);  // not present
    CHECK(adv.manufacturer_id == 0xFFFF);  // not present
    return true;
}

static bool test_shortened_local_name(void) {
    uint8_t data[] = {4, 0x08, 'A', 'B', 'C'};
    BleAdvData adv;
    CHECK(adv_parser_parse(data, sizeof(data), &adv));
    CHECK(strcmp(adv.device_name, "ABC") == 0);
    return true;
}

static bool test_tx_power(void) {
    // AD: len=2, type=0x0A, value=-12 (0xF4)
    uint8_t data[] = {2, 0x0A, 0xF4};
    BleAdvData adv;
    CHECK(adv_parser_parse(data, sizeof(data), &adv));
    CHECK(adv.tx_power == -12);
    return true;
}

static bool test_manufacturer_specific(void) {
    // AD: len=5, type=0xFF, company=0x004C (Apple LE), data=0xAA 0xBB
    uint8_t data[] = {5, 0xFF, 0x4C, 0x00, 0xAA, 0xBB};
    BleAdvData adv;
    CHECK(adv_parser_parse(data, sizeof(data), &adv));
    CHECK(adv.manufacturer_id == 0x004C);
    CHECK(adv.mfg_data_len == 2);
    CHECK(adv.mfg_data[0] == 0xAA);
    CHECK(adv.mfg_data[1] == 0xBB);
    CHECK(!adv.is_apple_findmy);  // not FindMy pattern
    return true;
}

static bool test_apple_findmy(void) {
    // Apple FindMy: company=0x004C, data starts with 0x12 0x19
    uint8_t data[] = {6, 0xFF, 0x4C, 0x00, 0x12, 0x19, 0x01};
    BleAdvData adv;
    CHECK(adv_parser_parse(data, sizeof(data), &adv));
    CHECK(adv.manufacturer_id == BLE_COMPANY_APPLE);
    CHECK(adv.is_apple_findmy == true);
    CHECK(adv.is_samsung_smarttag == false);
    return true;
}

static bool test_samsung_smarttag(void) {
    // Samsung SmartTag: company=0x0075, data starts with 0x01
    uint8_t data[] = {5, 0xFF, 0x75, 0x00, 0x01, 0x42};
    BleAdvData adv;
    CHECK(adv_parser_parse(data, sizeof(data), &adv));
    CHECK(adv.manufacturer_id == BLE_COMPANY_SAMSUNG);
    CHECK(adv.is_samsung_smarttag == true);
    CHECK(adv.is_apple_findmy == false);
    return true;
}

static bool test_service_uuids(void) {
    // AD: len=5, type=0x03 (Complete 16-bit UUIDs), UUIDs: 0x180A, 0xFD6F
    uint8_t data[] = {5, 0x03, 0x0A, 0x18, 0x6F, 0xFD};
    BleAdvData adv;
    CHECK(adv_parser_parse(data, sizeof(data), &adv));
    CHECK(adv.service_uuid_count == 2);
    CHECK(adv.service_uuids[0] == 0x180A);
    CHECK(adv.service_uuids[1] == 0xFD6F);
    return true;
}

static bool test_multiple_ad_entries(void) {
    // Name + TX Power + Manufacturer in one payload
    uint8_t data[] = {
        4, 0x09, 'F', 'o', 'o',      // Complete Local Name: "Foo"
        2, 0x0A, 0xEC,                 // TX Power: -20
        5, 0xFF, 0xE0, 0x00, 0x11, 0x22,  // Google (0x00E0)
    };
    BleAdvData adv;
    CHECK(adv_parser_parse(data, sizeof(data), &adv));
    CHECK(strcmp(adv.device_name, "Foo") == 0);
    CHECK(adv.tx_power == -20);
    CHECK(adv.manufacturer_id == 0x00E0);
    CHECK(adv.mfg_data_len == 2);
    return true;
}

static bool test_truncated_payload(void) {
    // AD claims len=10 but only 4 bytes available
    uint8_t data[] = {10, 0x09, 'A', 'B'};
    BleAdvData adv;
    // Should handle gracefully — not crash, return false (couldn't parse)
    bool result = adv_parser_parse(data, sizeof(data), &adv);
    CHECK(!result);  // truncated, no complete AD entry parsed
    return true;
}

static bool test_zero_length_ad(void) {
    // Zero-length AD entry should terminate parsing
    uint8_t data[] = {0, 0x09, 'A', 'B'};
    BleAdvData adv;
    CHECK(!adv_parser_parse(data, sizeof(data), &adv));
    return true;
}

static bool test_manufacturer_name_lookup(void) {
    CHECK(strcmp(adv_parser_manufacturer_name(BLE_COMPANY_APPLE), "Apple") == 0);
    CHECK(strcmp(adv_parser_manufacturer_name(BLE_COMPANY_SAMSUNG), "Samsung") == 0);
    CHECK(strcmp(adv_parser_manufacturer_name(BLE_COMPANY_GOOGLE), "Google") == 0);
    CHECK(strcmp(adv_parser_manufacturer_name(0xFFFF), "Unknown") == 0);
    CHECK(strcmp(adv_parser_manufacturer_name(0x1234), "Unknown") == 0);
    return true;
}

// ── Main ─────────────────────────────────────────────────────────────────────

int main(void) {
    printf("=== BLE Advertisement Parser Tests ===\n\n");

    RUN_TEST(test_empty_payload);
    RUN_TEST(test_complete_local_name);
    RUN_TEST(test_shortened_local_name);
    RUN_TEST(test_tx_power);
    RUN_TEST(test_manufacturer_specific);
    RUN_TEST(test_apple_findmy);
    RUN_TEST(test_samsung_smarttag);
    RUN_TEST(test_service_uuids);
    RUN_TEST(test_multiple_ad_entries);
    RUN_TEST(test_truncated_payload);
    RUN_TEST(test_zero_length_ad);
    RUN_TEST(test_manufacturer_name_lookup);

    printf("\n%d/%d tests passed.\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
