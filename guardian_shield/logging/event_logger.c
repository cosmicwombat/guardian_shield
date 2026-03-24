#include "event_logger.h"
#include "config/config_manager.h"
#include "ble/adv_parser.h"
#include <toolbox/stream/file_stream.h>
#include <furi_hal_rtc.h>
#include <stdio.h>

struct EventLogger {
    Storage* storage;
    Stream* stream;
    char session_name[64];
    bool session_active;
};

EventLogger* event_logger_alloc(Storage* storage) {
    EventLogger* logger = malloc(sizeof(EventLogger));
    memset(logger, 0, sizeof(EventLogger));
    logger->storage = storage;
    return logger;
}

void event_logger_free(EventLogger* logger) {
    if(logger->stream) {
        stream_free(logger->stream);
    }
    free(logger);
}

static const char* event_type_to_string(GuardianEventType type) {
    switch(type) {
    case GuardianEventTypeBeacon:         return "BEACON";
    case GuardianEventTypeProbeBroadcast: return "PROBE_BROADCAST";
    case GuardianEventTypeProbeDirected:  return "PROBE_DIRECTED";
    case GuardianEventTypeProbeScan:      return "PROBE_SCAN";
    case GuardianEventTypeDeauth:         return "DEAUTH";
    case GuardianEventTypePwnagotchi:     return "PWNAGOTCHI";
    case GuardianEventTypeEvilTwin:       return "EVIL_TWIN";
    case GuardianEventTypeRfSignal:       return "RF_SIGNAL";
    case GuardianEventTypeRfJamming:      return "RF_JAMMING";
    case GuardianEventTypeBleDevice:      return "BLE_DEVICE";
    case GuardianEventTypeBleAirTag:      return "BLE_AIRTAG";
    case GuardianEventTypeBleSpam:        return "BLE_SPAM";
    case GuardianEventTypeConnectionLost: return "CONNECTION_LOST";
    case GuardianEventTypeSessionSummary: return "SESSION_SUMMARY";
    default:                              return "UNKNOWN";
    }
}

static const char* severity_to_string(GuardianSeverity sev) {
    switch(sev) {
    case GuardianSeverityLow:      return "LOW";
    case GuardianSeverityMedium:   return "MEDIUM";
    case GuardianSeverityHigh:     return "HIGH";
    case GuardianSeverityCritical: return "CRITICAL";
    default:                       return "NONE";
    }
}

bool event_logger_start_session(EventLogger* logger) {
    storage_simply_mkdir(logger->storage, GUARDIAN_DATA_DIR);
    storage_simply_mkdir(logger->storage, GUARDIAN_SESSIONS_DIR);

    DateTime dt;
    furi_hal_rtc_get_datetime(&dt);

    snprintf(logger->session_name, sizeof(logger->session_name),
             "%04d-%02d-%02d_%02d%02d%02d",
             dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second);

    char path[128];
    snprintf(path, sizeof(path), "%s/%s.ndjson", GUARDIAN_SESSIONS_DIR, logger->session_name);

    logger->stream = file_stream_alloc(logger->storage);
    if(!file_stream_open(logger->stream, path, FSAM_WRITE, FSOM_CREATE_ALWAYS)) {
        stream_free(logger->stream);
        logger->stream = NULL;
        return false;
    }

    logger->session_active = true;
    return true;
}

void event_logger_log_session_start(EventLogger* logger, const GuardianConfig* config) {
    if(!logger->session_active || !logger->stream) return;

    DateTime dt;
    furi_hal_rtc_get_datetime(&dt);

    FuriString* line = furi_string_alloc_printf(
        "{\"type\":\"SESSION_START\","
        "\"ts\":\"%04d-%02d-%02dT%02d:%02d:%02d\","
        "\"firmware_version\":\"1.0.0\","
        "\"discovery_duration_ms\":15000,"
        "\"config\":{"
        "\"honeypot_ssid\":\"%s\","
        "\"honeypot_broadcast\":%s,"
        "\"sniff_probes\":%s,"
        "\"sniff_deauths\":%s,"
        "\"sniff_beacons\":%s,"
        "\"detect_pwnagotchi\":%s,"
        "\"alert_led_threshold\":%d,"
        "\"alert_vibro_threshold\":%d,"
        "\"alert_speaker_threshold\":%d}}\n",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second,
        config->honeypot.ssid,
        config->honeypot.broadcast ? "true" : "false",
        config->honeypot.sniff_probes ? "true" : "false",
        config->honeypot.sniff_deauths ? "true" : "false",
        config->honeypot.sniff_beacons ? "true" : "false",
        config->honeypot.detect_pwnagotchi ? "true" : "false",
        (int)config->alerts.led.threshold,
        (int)config->alerts.vibration.threshold,
        (int)config->alerts.speaker.threshold);

    stream_write_string(logger->stream, line);
    furi_string_free(line);
}

void event_logger_log_event(EventLogger* logger, const GuardianEvent* event) {
    if(!logger->session_active || !logger->stream) return;

    DateTime dt;
    furi_hal_rtc_get_datetime(&dt);

    char mac_str[18];
    snprintf(mac_str, sizeof(mac_str), "%02X:%02X:%02X:%02X:%02X:%02X",
             event->src_mac[0], event->src_mac[1], event->src_mac[2],
             event->src_mac[3], event->src_mac[4], event->src_mac[5]);

    FuriString* line = furi_string_alloc_printf(
        "{\"id\":%lu,\"ts\":\"%04d-%02d-%02dT%02d:%02d:%02d\","
        "\"type\":\"%s\",\"severity\":\"%s\",\"score\":%d,"
        "\"src_mac\":\"%s\",\"rssi\":%d",
        (unsigned long)event->id,
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second,
        event_type_to_string(event->type),
        severity_to_string(event->severity),
        event->score,
        mac_str,
        event->rssi);

    // Build details object with all available fields
    {
        bool has_detail = false;
        if(event->ssid[0]) {
            furi_string_cat_printf(line, ",\"details\":{\"ssid\":\"%s\"", event->ssid);
            has_detail = true;
        }
        if(event->channel > 0) {
            furi_string_cat_printf(line, has_detail ? ",\"channel\":%d" : ",\"details\":{\"channel\":%d", event->channel);
            has_detail = true;
        }
        if(event->frequency > 0) {
            furi_string_cat_printf(line, has_detail ? ",\"frequency\":%lu" : ",\"details\":{\"frequency\":%lu",
                                   (unsigned long)event->frequency);
            has_detail = true;
        }
        if(event->ble_name[0]) {
            furi_string_cat_printf(line, has_detail ? ",\"ble_name\":\"%s\"" : ",\"details\":{\"ble_name\":\"%s\"",
                                   event->ble_name);
            has_detail = true;
        }
        // BLE-specific fields for BLE_DEVICE, BLE_AIRTAG, BLE_SPAM events
        if(event->type == GuardianEventTypeBleDevice ||
           event->type == GuardianEventTypeBleAirTag ||
           event->type == GuardianEventTypeBleSpam) {
            if(event->manufacturer_id != 0xFFFF) {
                furi_string_cat_printf(line,
                    has_detail ? ",\"manufacturer_id\":%u,\"manufacturer\":\"%s\""
                               : ",\"details\":{\"manufacturer_id\":%u,\"manufacturer\":\"%s\"",
                    (unsigned)event->manufacturer_id,
                    adv_parser_manufacturer_name(event->manufacturer_id));
                has_detail = true;
            }
            if(event->tx_power_adv != 0x7F) {
                furi_string_cat_printf(line,
                    has_detail ? ",\"tx_power\":%d"
                               : ",\"details\":{\"tx_power\":%d",
                    (int)event->tx_power_adv);
                has_detail = true;
            }
            if(event->is_tracker) {
                furi_string_cat_printf(line,
                    has_detail ? ",\"is_tracker\":true"
                               : ",\"details\":{\"is_tracker\":true");
                has_detail = true;
            }
        }
        if(has_detail) {
            furi_string_cat_printf(line, "}");
        }
    }

    if(event->raw[0]) {
        furi_string_cat_printf(line, ",\"raw\":\"");
        for(const char* p = event->raw; *p; p++) {
            if(*p == '"') furi_string_cat_printf(line, "\\\"");
            else if(*p == '\\') furi_string_cat_printf(line, "\\\\");
            else furi_string_push_back(line, *p);
        }
        furi_string_cat_printf(line, "\"");
    }

    furi_string_cat_printf(line, "}\n");

    stream_write_string(logger->stream, line);
    furi_string_free(line);
}

void event_logger_end_session(EventLogger* logger, uint32_t total_events,
                               uint32_t unique_macs, uint32_t duration_sec) {
    if(!logger->session_active || !logger->stream) return;

    DateTime dt;
    furi_hal_rtc_get_datetime(&dt);

    FuriString* summary = furi_string_alloc_printf(
        "{\"type\":\"SESSION_SUMMARY\","
        "\"ts\":\"%04d-%02d-%02dT%02d:%02d:%02d\","
        "\"total_events\":%lu,\"unique_macs\":%lu,\"duration_sec\":%lu}\n",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second,
        (unsigned long)total_events,
        (unsigned long)unique_macs,
        (unsigned long)duration_sec);

    stream_write_string(logger->stream, summary);
    furi_string_free(summary);

    stream_free(logger->stream);
    logger->stream = NULL;
    logger->session_active = false;
}

const char* event_logger_get_session_name(EventLogger* logger) {
    return logger->session_name;
}
