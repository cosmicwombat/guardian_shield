#include "marauder_parser.h"

#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// ── Internal helpers ──────────────────────────────────────────────────────────

/**
 * Copy the value of a string field that starts after `marker` and ends before
 * the first of the known `terminators` (or at end-of-string / field_max-1).
 *
 * Returns a pointer just past the copied region in `src`, or NULL if `marker`
 * was not found.
 */
static const char* extract_string_field(
    const char* src,
    const char* marker,
    const char* const* terminators,
    char* dest,
    size_t dest_size) {
    const char* start = strstr(src, marker);
    if(!start) return NULL;
    start += strlen(marker);

    /* find earliest terminator */
    const char* end = start + strlen(start); /* default: end-of-string */
    if(terminators) {
        for(int i = 0; terminators[i]; i++) {
            const char* t = strstr(start, terminators[i]);
            if(t && t < end) end = t;
        }
    }

    size_t len = (size_t)(end - start);
    if(len >= dest_size) len = dest_size - 1;
    memcpy(dest, start, len);
    dest[len] = '\0';

    /* trim trailing spaces */
    while(len > 0 && dest[len - 1] == ' ') {
        dest[--len] = '\0';
    }

    return end;
}

/**
 * Extract an integer (signed) field after `marker`.
 * Returns true on success.
 */
static bool extract_int_field(const char* src, const char* marker, int* out) {
    const char* p = strstr(src, marker);
    if(!p) return false;
    p += strlen(marker);
    *out = atoi(p);
    return true;
}

/**
 * Extract a MAC address "AA:BB:CC:DD:EE:FF" after `marker`.
 * Returns true on success.
 */
static bool extract_mac_field(const char* src, const char* marker, uint8_t mac[6]) {
    const char* p = strstr(src, marker);
    if(!p) return false;
    p += strlen(marker);
    unsigned int b[6] = {0};
    if(sscanf(p, "%02X:%02X:%02X:%02X:%02X:%02X", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) !=
       6) {
        return false;
    }
    for(int i = 0; i < 6; i++) mac[i] = (uint8_t)b[i];
    return true;
}

// ── Public API ────────────────────────────────────────────────────────────────

bool marauder_parse_line(const char* line, GuardianEvent* out, const char* honeypot_ssid) {
    if(!line || !out) return false;

    /* Skip empty lines */
    if(line[0] == '\0') return false;

    /* Skip command echoes ("> ...") */
    if(line[0] == '>') return false;

    /* Zero out the event */
    memset(out, 0, sizeof(GuardianEvent));
    out->severity = GuardianSeverityNone;

    /* Save raw line (truncated to fit) */
    strncpy(out->raw, line, sizeof(out->raw) - 1);
    out->raw[sizeof(out->raw) - 1] = '\0';

    /* Known terminators used when extracting string fields */
    static const char* ssid_terminators[] = {" SRC: ", " RSSI: ", " BSSID: ", " Ch: ", " DST: ", " SSID: ", NULL};
    static const char* name_terminators[] = {" RSSI: ", " Ch: ", NULL};

    // ── Probe ─────────────────────────────────────────────────────────────────
    if(strncmp(line, "Probe:", 6) == 0) {
        /* SSID (may be empty) */
        char ssid[33] = {0};
        extract_string_field(line, "SSID: ", ssid_terminators, ssid, sizeof(ssid));

        /* SRC MAC */
        uint8_t src[6] = {0};
        extract_mac_field(line, "SRC: ", src);

        /* RSSI */
        int rssi = 0;
        extract_int_field(line, "RSSI: ", &rssi);

        /* Classify */
        bool directed = (ssid[0] != '\0') && honeypot_ssid && (honeypot_ssid[0] != '\0') &&
                        (strcmp(ssid, honeypot_ssid) == 0);

        out->type = directed ? GuardianEventTypeProbeDirected : GuardianEventTypeProbeBroadcast;
        strncpy(out->ssid, ssid, sizeof(out->ssid) - 1);
        memcpy(out->src_mac, src, 6);
        out->rssi = (int8_t)rssi;
        return true;
    }

    // ── Deauth ────────────────────────────────────────────────────────────────
    if(strncmp(line, "Deauth:", 7) == 0) {
        uint8_t src[6] = {0}, dst[6] = {0};
        int rssi = 0, ch = 0;

        extract_mac_field(line, "SRC: ", src);
        extract_mac_field(line, "DST: ", dst);
        extract_int_field(line, "RSSI: ", &rssi);
        extract_int_field(line, "Ch: ", &ch);

        out->type = GuardianEventTypeDeauth;
        memcpy(out->src_mac, src, 6);
        memcpy(out->dst_mac, dst, 6);
        out->rssi = (int8_t)rssi;
        out->channel = (uint8_t)ch;
        return true;
    }

    // ── Beacon ────────────────────────────────────────────────────────────────
    if(strncmp(line, "Beacon:", 7) == 0) {
        char ssid[33] = {0};
        uint8_t bssid[6] = {0};
        int rssi = 0, ch = 0;

        extract_string_field(line, "SSID: ", ssid_terminators, ssid, sizeof(ssid));
        extract_mac_field(line, "BSSID: ", bssid);
        extract_int_field(line, "Ch: ", &ch);
        extract_int_field(line, "RSSI: ", &rssi);

        out->type = GuardianEventTypeBeacon;
        strncpy(out->ssid, ssid, sizeof(out->ssid) - 1);
        memcpy(out->src_mac, bssid, 6); /* BSSID stored in src_mac */
        out->channel = (uint8_t)ch;
        out->rssi = (int8_t)rssi;
        return true;
    }

    // ── Pwnagotchi ────────────────────────────────────────────────────────────
    if(strncmp(line, "Pwnagotchi:", 11) == 0) {
        /* Name follows directly after "Pwnagotchi: " */
        char name[33] = {0};
        int rssi = 0, ch = 0;

        extract_string_field(line, "Pwnagotchi: ", name_terminators, name, sizeof(name));
        extract_int_field(line, "RSSI: ", &rssi);
        extract_int_field(line, "Ch: ", &ch);

        out->type = GuardianEventTypePwnagotchi;
        strncpy(out->ssid, name, sizeof(out->ssid) - 1); /* name stored in ssid */
        out->rssi = (int8_t)rssi;
        out->channel = (uint8_t)ch;
        return true;
    }

    /* Unrecognised line — ignore */
    return false;
}
