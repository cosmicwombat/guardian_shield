#include "adv_parser.h"
#include <string.h>

bool adv_parser_parse(const uint8_t* data, uint8_t len, BleAdvData* out) {
    if(!data || !out) return false;

    memset(out, 0, sizeof(BleAdvData));
    out->tx_power = 0x7F;         // sentinel: not present
    out->manufacturer_id = 0xFFFF; // sentinel: not present

    if(len == 0) return false;

    bool parsed_any = false;
    uint8_t pos = 0;

    while(pos < len) {
        uint8_t ad_len = data[pos];
        if(ad_len == 0) break;              // zero-length terminates
        if(pos + ad_len >= len) break;       // truncated — stop gracefully

        uint8_t ad_type = data[pos + 1];
        const uint8_t* ad_data = &data[pos + 2];
        uint8_t ad_data_len = ad_len - 1;    // subtract type byte

        switch(ad_type) {
        case BLE_AD_TYPE_SHORT_NAME:
        case BLE_AD_TYPE_COMPLETE_NAME: {
            uint8_t copy_len = ad_data_len;
            if(copy_len >= ADV_PARSER_NAME_MAX) copy_len = ADV_PARSER_NAME_MAX - 1;
            memcpy(out->device_name, ad_data, copy_len);
            out->device_name[copy_len] = '\0';
            parsed_any = true;
            break;
        }

        case BLE_AD_TYPE_TX_POWER:
            if(ad_data_len >= 1) {
                out->tx_power = (int8_t)ad_data[0];
                parsed_any = true;
            }
            break;

        case BLE_AD_TYPE_INCOMPLETE_UUID16:
        case BLE_AD_TYPE_COMPLETE_UUID16:
            for(uint8_t i = 0; i + 1 < ad_data_len && out->service_uuid_count < ADV_PARSER_UUID_MAX; i += 2) {
                out->service_uuids[out->service_uuid_count++] =
                    (uint16_t)ad_data[i] | ((uint16_t)ad_data[i + 1] << 8);
            }
            parsed_any = true;
            break;

        case BLE_AD_TYPE_MFG_SPECIFIC:
            if(ad_data_len >= 2) {
                out->manufacturer_id = (uint16_t)ad_data[0] | ((uint16_t)ad_data[1] << 8);
                uint8_t remaining = ad_data_len - 2;
                if(remaining > ADV_PARSER_MFG_DATA_MAX) remaining = ADV_PARSER_MFG_DATA_MAX;
                memcpy(out->mfg_data, &ad_data[2], remaining);
                out->mfg_data_len = remaining;

                // Apple FindMy detection: company 0x004C, data starts with 0x12 0x19
                if(out->manufacturer_id == BLE_COMPANY_APPLE &&
                   out->mfg_data_len >= 2 &&
                   out->mfg_data[0] == 0x12 && out->mfg_data[1] == 0x19) {
                    out->is_apple_findmy = true;
                }

                // Samsung SmartTag: company 0x0075, data starts with 0x01
                if(out->manufacturer_id == BLE_COMPANY_SAMSUNG &&
                   out->mfg_data_len >= 1 &&
                   out->mfg_data[0] == 0x01) {
                    out->is_samsung_smarttag = true;
                }

                parsed_any = true;
            }
            break;

        default:
            // Skip unknown AD types
            break;
        }

        pos += ad_len + 1;  // advance past length byte + ad_len bytes
    }

    return parsed_any;
}

const char* adv_parser_manufacturer_name(uint16_t company_id) {
    switch(company_id) {
    case BLE_COMPANY_APPLE:     return "Apple";
    case BLE_COMPANY_MICROSOFT: return "Microsoft";
    case BLE_COMPANY_SAMSUNG:   return "Samsung";
    case BLE_COMPANY_GOOGLE:    return "Google";
    case BLE_COMPANY_TILE:      return "Tile";
    case BLE_COMPANY_AMAZON:    return "Amazon";
    case BLE_COMPANY_SONY:      return "Sony";
    case BLE_COMPANY_HUAWEI:    return "Huawei";
    case BLE_COMPANY_XIAOMI:    return "Xiaomi";
    case BLE_COMPANY_FITBIT:    return "Fitbit";
    case 0x0059: return "Nordic Semi";
    case 0x000D: return "Texas Instruments";
    case 0x000F: return "Broadcom";
    case 0x001D: return "Qualcomm";
    case 0x0002: return "Intel";
    case 0x0087: return "Garmin";
    case 0x0310: return "Bose";
    case 0x02E5: return "Espressif";
    case 0xFFFF: return "Unknown";
    default:     return "Unknown";
    }
}
