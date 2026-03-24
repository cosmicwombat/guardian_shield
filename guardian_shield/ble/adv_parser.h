#pragma once

#include <stdint.h>
#include <stdbool.h>

#define ADV_PARSER_NAME_MAX 32
#define ADV_PARSER_MFG_DATA_MAX 28
#define ADV_PARSER_UUID_MAX 8

// BLE AD Types
#define BLE_AD_TYPE_FLAGS              0x01
#define BLE_AD_TYPE_INCOMPLETE_UUID16  0x02
#define BLE_AD_TYPE_COMPLETE_UUID16    0x03
#define BLE_AD_TYPE_SHORT_NAME         0x08
#define BLE_AD_TYPE_COMPLETE_NAME      0x09
#define BLE_AD_TYPE_TX_POWER           0x0A
#define BLE_AD_TYPE_MFG_SPECIFIC       0xFF

// Well-known BLE Company IDs (Bluetooth SIG)
#define BLE_COMPANY_APPLE     0x004C
#define BLE_COMPANY_MICROSOFT 0x0006
#define BLE_COMPANY_SAMSUNG   0x0075
#define BLE_COMPANY_GOOGLE    0x00E0
#define BLE_COMPANY_TILE      0x03DA
#define BLE_COMPANY_AMAZON    0x0171
#define BLE_COMPANY_SONY      0x012D
#define BLE_COMPANY_HUAWEI    0x027D
#define BLE_COMPANY_XIAOMI    0x038F
#define BLE_COMPANY_FITBIT    0x0473

typedef struct {
    char device_name[ADV_PARSER_NAME_MAX];  // From AD type 0x08 or 0x09
    int8_t tx_power;                         // AD type 0x0A; 0x7F = not present
    uint16_t manufacturer_id;                // AD type 0xFF first 2 bytes LE; 0xFFFF = not present
    uint8_t mfg_data[ADV_PARSER_MFG_DATA_MAX];
    uint8_t mfg_data_len;
    uint16_t service_uuids[ADV_PARSER_UUID_MAX];
    uint8_t service_uuid_count;
    bool is_apple_findmy;       // Apple FindMy network (AirTag, etc.)
    bool is_samsung_smarttag;   // Samsung SmartThings tracker
} BleAdvData;

/** Parse BLE advertisement LTV payload into structured data.
 *  Returns true if at least one AD structure was successfully parsed. */
bool adv_parser_parse(const uint8_t* data, uint8_t len, BleAdvData* out);

/** Get human-readable manufacturer name from BLE Company ID.
 *  Returns "Unknown" for unrecognised IDs. */
const char* adv_parser_manufacturer_name(uint16_t company_id);
