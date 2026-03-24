#include "config_manager.h"
#include <toolbox/stream/file_stream.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

void config_manager_set_defaults(GuardianConfig* config) {
    strncpy(config->honeypot.ssid, "NETGEAR_5G_Guest", sizeof(config->honeypot.ssid));
    config->honeypot.broadcast = false;  // Off by default — user enables via Honeypot Config
    config->honeypot.sniff_probes = true;
    config->honeypot.sniff_deauths = true;
    config->honeypot.sniff_beacons = false;
    config->honeypot.detect_pwnagotchi = true;

    config->alerts.screen.enabled = true;
    config->alerts.screen.threshold = GuardianSeverityLow;
    config->alerts.led.enabled = true;
    config->alerts.led.threshold = GuardianSeverityMedium;
    config->alerts.vibration.enabled = true;
    config->alerts.vibration.threshold = GuardianSeverityHigh;
    config->alerts.speaker.enabled = true;
    config->alerts.speaker.threshold = GuardianSeverityCritical;
}

static bool write_config_line(Stream* stream, const char* key, const char* value) {
    FuriString* line = furi_string_alloc_printf("%s=%s\n", key, value);
    bool ok = stream_write_string(stream, line);
    furi_string_free(line);
    return ok;
}

static bool write_config_bool(Stream* stream, const char* key, bool value) {
    return write_config_line(stream, key, value ? "true" : "false");
}

static bool write_config_int(Stream* stream, const char* key, int value) {
    char buf[12];
    snprintf(buf, sizeof(buf), "%d", value);
    return write_config_line(stream, key, buf);
}

bool config_manager_save(Storage* storage, const GuardianConfig* config) {
    storage_simply_mkdir(storage, GUARDIAN_DATA_DIR);

    Stream* stream = file_stream_alloc(storage);
    if(!file_stream_open(stream, GUARDIAN_CONFIG_PATH, FSAM_WRITE, FSOM_CREATE_ALWAYS)) {
        stream_free(stream);
        return false;
    }

    write_config_line(stream, "honeypot.ssid", config->honeypot.ssid);
    write_config_bool(stream, "honeypot.broadcast", config->honeypot.broadcast);
    write_config_bool(stream, "honeypot.sniff_probes", config->honeypot.sniff_probes);
    write_config_bool(stream, "honeypot.sniff_deauths", config->honeypot.sniff_deauths);
    write_config_bool(stream, "honeypot.sniff_beacons", config->honeypot.sniff_beacons);
    write_config_bool(stream, "honeypot.detect_pwnagotchi", config->honeypot.detect_pwnagotchi);

    write_config_bool(stream, "alerts.screen.enabled", config->alerts.screen.enabled);
    write_config_int(stream, "alerts.screen.threshold", config->alerts.screen.threshold);
    write_config_bool(stream, "alerts.led.enabled", config->alerts.led.enabled);
    write_config_int(stream, "alerts.led.threshold", config->alerts.led.threshold);
    write_config_bool(stream, "alerts.vibration.enabled", config->alerts.vibration.enabled);
    write_config_int(stream, "alerts.vibration.threshold", config->alerts.vibration.threshold);
    write_config_bool(stream, "alerts.speaker.enabled", config->alerts.speaker.enabled);
    write_config_int(stream, "alerts.speaker.threshold", config->alerts.speaker.threshold);

    stream_free(stream);
    return true;
}

static bool parse_line(const char* line, char* key, size_t key_size, char* value, size_t val_size) {
    const char* eq = strchr(line, '=');
    if(!eq) return false;
    size_t klen = eq - line;
    if(klen >= key_size) return false;
    memcpy(key, line, klen);
    key[klen] = '\0';
    strncpy(value, eq + 1, val_size - 1);
    value[val_size - 1] = '\0';
    size_t vlen = strlen(value);
    while(vlen > 0 && (value[vlen - 1] == '\n' || value[vlen - 1] == '\r')) {
        value[--vlen] = '\0';
    }
    return true;
}

static bool parse_bool(const char* value) {
    return strcmp(value, "true") == 0;
}

bool config_manager_load(Storage* storage, GuardianConfig* config) {
    config_manager_set_defaults(config);

    Stream* stream = file_stream_alloc(storage);
    if(!file_stream_open(stream, GUARDIAN_CONFIG_PATH, FSAM_READ, FSOM_OPEN_EXISTING)) {
        stream_free(stream);
        return false;
    }

    FuriString* line = furi_string_alloc();
    char key[64], value[64];

    while(stream_read_line(stream, line)) {
        if(!parse_line(furi_string_get_cstr(line), key, sizeof(key), value, sizeof(value)))
            continue;

        if(strcmp(key, "honeypot.ssid") == 0)
            strncpy(config->honeypot.ssid, value, sizeof(config->honeypot.ssid) - 1);
        else if(strcmp(key, "honeypot.broadcast") == 0)
            config->honeypot.broadcast = parse_bool(value);
        else if(strcmp(key, "honeypot.sniff_probes") == 0)
            config->honeypot.sniff_probes = parse_bool(value);
        else if(strcmp(key, "honeypot.sniff_deauths") == 0)
            config->honeypot.sniff_deauths = parse_bool(value);
        else if(strcmp(key, "honeypot.sniff_beacons") == 0)
            config->honeypot.sniff_beacons = parse_bool(value);
        else if(strcmp(key, "honeypot.detect_pwnagotchi") == 0)
            config->honeypot.detect_pwnagotchi = parse_bool(value);
        else if(strcmp(key, "alerts.screen.enabled") == 0)
            config->alerts.screen.enabled = parse_bool(value);
        else if(strcmp(key, "alerts.screen.threshold") == 0)
            config->alerts.screen.threshold = atoi(value);
        else if(strcmp(key, "alerts.led.enabled") == 0)
            config->alerts.led.enabled = parse_bool(value);
        else if(strcmp(key, "alerts.led.threshold") == 0)
            config->alerts.led.threshold = atoi(value);
        else if(strcmp(key, "alerts.vibration.enabled") == 0)
            config->alerts.vibration.enabled = parse_bool(value);
        else if(strcmp(key, "alerts.vibration.threshold") == 0)
            config->alerts.vibration.threshold = atoi(value);
        else if(strcmp(key, "alerts.speaker.enabled") == 0)
            config->alerts.speaker.enabled = parse_bool(value);
        else if(strcmp(key, "alerts.speaker.threshold") == 0)
            config->alerts.speaker.threshold = atoi(value);
    }

    furi_string_free(line);
    stream_free(stream);
    return true;
}

// ─── Whitelist ───────────────────────────────────────────────────────────────

static void mac_to_string(const uint8_t mac[6], char* out) {
    snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static bool string_to_mac(const char* str, uint8_t mac[6]) {
    unsigned int m[6];
    if(sscanf(str, "%02X:%02X:%02X:%02X:%02X:%02X", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6)
        return false;
    for(int i = 0; i < 6; i++) mac[i] = (uint8_t)m[i];
    return true;
}

bool whitelist_manager_save(Storage* storage, const Whitelist* whitelist) {
    storage_simply_mkdir(storage, GUARDIAN_DATA_DIR);

    Stream* stream = file_stream_alloc(storage);
    if(!file_stream_open(stream, GUARDIAN_WHITELIST_PATH, FSAM_WRITE, FSOM_CREATE_ALWAYS)) {
        stream_free(stream);
        return false;
    }

    for(int i = 0; i < whitelist->count; i++) {
        char mac_str[18];
        mac_to_string(whitelist->entries[i].mac, mac_str);
        FuriString* line = furi_string_alloc_printf("%s|%s\n", mac_str, whitelist->entries[i].label);
        stream_write_string(stream, line);
        furi_string_free(line);
    }

    stream_free(stream);
    return true;
}

bool whitelist_manager_load(Storage* storage, Whitelist* whitelist) {
    memset(whitelist, 0, sizeof(Whitelist));

    Stream* stream = file_stream_alloc(storage);
    if(!file_stream_open(stream, GUARDIAN_WHITELIST_PATH, FSAM_READ, FSOM_OPEN_EXISTING)) {
        stream_free(stream);
        return false;
    }

    FuriString* line = furi_string_alloc();
    while(stream_read_line(stream, line) && whitelist->count < WHITELIST_MAX_ENTRIES) {
        const char* s = furi_string_get_cstr(line);
        const char* sep = strchr(s, '|');
        if(!sep) continue;

        char mac_str[18];
        size_t mlen = sep - s;
        if(mlen >= sizeof(mac_str)) continue;
        memcpy(mac_str, s, mlen);
        mac_str[mlen] = '\0';

        WhitelistEntry* entry = &whitelist->entries[whitelist->count];
        if(!string_to_mac(mac_str, entry->mac)) continue;

        const char* label = sep + 1;
        strncpy(entry->label, label, sizeof(entry->label) - 1);
        size_t llen = strlen(entry->label);
        while(llen > 0 && (entry->label[llen - 1] == '\n' || entry->label[llen - 1] == '\r')) {
            entry->label[--llen] = '\0';
        }

        whitelist->count++;
    }

    furi_string_free(line);
    stream_free(stream);
    return true;
}

bool whitelist_manager_check(const Whitelist* whitelist, const uint8_t mac[6]) {
    for(int i = 0; i < whitelist->count; i++) {
        if(memcmp(whitelist->entries[i].mac, mac, 6) == 0) return true;
    }
    return false;
}

bool whitelist_manager_add(Whitelist* whitelist, const uint8_t mac[6], const char* label) {
    if(whitelist->count >= WHITELIST_MAX_ENTRIES) return false;
    WhitelistEntry* entry = &whitelist->entries[whitelist->count];
    memcpy(entry->mac, mac, 6);
    strncpy(entry->label, label ? label : "", sizeof(entry->label) - 1);
    entry->label[sizeof(entry->label) - 1] = '\0';
    whitelist->count++;
    return true;
}

void whitelist_manager_remove(Whitelist* whitelist, uint8_t index) {
    if(index >= whitelist->count) return;
    for(int i = index; i < whitelist->count - 1; i++) {
        whitelist->entries[i] = whitelist->entries[i + 1];
    }
    whitelist->count--;
}
