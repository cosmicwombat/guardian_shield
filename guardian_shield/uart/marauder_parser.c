#include "marauder_parser.h"

#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// ── Internal helpers ──────────────────────────────────────────────────────────

static bool parse_mac(const char* str, uint8_t mac[6]) {
    unsigned int b[6] = {0};
    // %02X already matches both uppercase and lowercase hex
    if(sscanf(str, "%02X:%02X:%02X:%02X:%02X:%02X",
              &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) {
        return false;
    }
    for(int i = 0; i < 6; i++) mac[i] = (uint8_t)b[i];
    return true;
}

// ── Public API ────────────────────────────────────────────────────────────────

/**
 * Marauder v1.11.0 actual serial output formats:
 *
 * sniffprobe:
 *   "-45 Ch: 6 Client: AA:BB:CC:DD:EE:FF Requesting: NetworkName"
 *
 * sniffdeauth:
 *   "-40 Ch: 6 AA:BB:CC:DD:EE:FF -> 11:22:33:44:55:66"
 *
 * sniffbeacon (beacon frames detected during probe scan):
 *   Beacon frames are processed differently in Marauder — they go through
 *   AP scanning, not a separate text output. We detect them via probe mode.
 *
 * sniffpwnagotchi:
 *   "Pwnagotchi beacon detected!"
 */

bool marauder_parse_line(const char* line, GuardianEvent* out, const char* honeypot_ssid) {
    if(!line || !out) return false;
    if(line[0] == '\0') return false;

    /* Zero out the event */
    memset(out, 0, sizeof(GuardianEvent));
    out->severity = GuardianSeverityNone;

    /* Save raw line */
    strncpy(out->raw, line, sizeof(out->raw) - 1);
    out->raw[sizeof(out->raw) - 1] = '\0';

    // ── Probe Request ─────────────────────────────────────────────────────
    // Format: "-45 Ch: 6 Client: AA:BB:CC:DD:EE:FF Requesting: NetworkName"
    // The line starts with RSSI (negative number or number)
    {
        const char* client_marker = strstr(line, "Client: ");
        const char* requesting_marker = strstr(line, "Requesting: ");
        if(client_marker) {
            /* Parse RSSI from start of line */
            int rssi = atoi(line);

            /* Parse channel */
            int channel = 0;
            const char* ch_marker = strstr(line, "Ch: ");
            if(ch_marker) {
                channel = atoi(ch_marker + 4);
            }

            /* Parse client MAC */
            uint8_t src[6] = {0};
            parse_mac(client_marker + 8, src);

            /* Parse SSID (after "Requesting: ") */
            char ssid[33] = {0};
            if(requesting_marker) {
                const char* ssid_start = requesting_marker + 12;
                size_t ssid_len = strlen(ssid_start);
                if(ssid_len >= sizeof(ssid)) ssid_len = sizeof(ssid) - 1;
                memcpy(ssid, ssid_start, ssid_len);
                ssid[ssid_len] = '\0';
                /* Trim trailing whitespace */
                while(ssid_len > 0 && (ssid[ssid_len - 1] == ' ' || ssid[ssid_len - 1] == '\r')) {
                    ssid[--ssid_len] = '\0';
                }
            }

            /* Classify: directed if SSID matches honeypot */
            bool directed = (ssid[0] != '\0') && honeypot_ssid && (honeypot_ssid[0] != '\0') &&
                            (strcmp(ssid, honeypot_ssid) == 0);

            out->type = directed ? GuardianEventTypeProbeDirected : GuardianEventTypeProbeBroadcast;
            strncpy(out->ssid, ssid, sizeof(out->ssid) - 1);
            memcpy(out->src_mac, src, 6);
            out->rssi = (int8_t)rssi;
            out->channel = (uint8_t)channel;
            return true;
        }
    }

    // ── Deauth ────────────────────────────────────────────────────────────
    // Format: "-40 Ch: 6 AA:BB:CC:DD:EE:FF -> 11:22:33:44:55:66"
    {
        const char* arrow = strstr(line, " -> ");
        const char* ch_marker = strstr(line, "Ch: ");
        if(arrow && ch_marker && !strstr(line, "Client:")) {
            /* Parse RSSI from start */
            int rssi = atoi(line);

            /* Parse channel */
            int channel = atoi(ch_marker + 4);

            /* Find src MAC: it's between "Ch: N " and " -> " */
            /* Skip past "Ch: N " to find the MAC */
            const char* after_ch = ch_marker + 4;
            while(*after_ch && *after_ch != ' ') after_ch++; /* skip channel number */
            while(*after_ch == ' ') after_ch++; /* skip spaces */

            uint8_t src[6] = {0}, dst[6] = {0};
            parse_mac(after_ch, src);
            parse_mac(arrow + 4, dst);

            out->type = GuardianEventTypeDeauth;
            memcpy(out->src_mac, src, 6);
            memcpy(out->dst_mac, dst, 6);
            out->rssi = (int8_t)rssi;
            out->channel = (uint8_t)channel;
            return true;
        }
    }

    // ── Beacon / AP Scan ────────────────────────────────────────────────────
    // sniffbeacon format: "-45 Ch: 6 AA:BB:CC:DD:EE:FF ESSID: NetworkName"
    // scanap format:      "Ch: 6 RSSI: -45 BSSID: AA:BB:CC:DD:EE:FF ESSID: NetworkName"
    // Both have "ESSID: " but NOT "Client:" or " -> "
    {
        const char* essid_marker = strstr(line, "ESSID: ");
        if(essid_marker && !strstr(line, "Client:") && !strstr(line, " -> ")) {
            int rssi = 0;
            int channel = 0;
            uint8_t src[6] = {0};

            /* Try RSSI from "RSSI: " marker (scanap format) */
            const char* rssi_marker = strstr(line, "RSSI: ");
            if(rssi_marker) {
                rssi = atoi(rssi_marker + 6);
            } else {
                /* Try RSSI from start of line (sniffbeacon format) */
                rssi = atoi(line);
                if(rssi == 0 && line[0] != '0' && line[0] != '-') {
                    goto not_beacon;
                }
            }

            /* Parse channel from "Ch: " */
            const char* ch_marker = strstr(line, "Ch: ");
            if(ch_marker) {
                channel = atoi(ch_marker + 4);
            }

            /* Parse MAC from "BSSID: " (scanap) or after channel (sniffbeacon) */
            const char* bssid_marker = strstr(line, "BSSID: ");
            if(bssid_marker) {
                parse_mac(bssid_marker + 7, src);
            } else if(ch_marker) {
                const char* after_ch = ch_marker + 4;
                while(*after_ch && *after_ch != ' ') after_ch++;
                while(*after_ch == ' ') after_ch++;
                parse_mac(after_ch, src);
            }

            /* Parse SSID from after "ESSID: " */
            char ssid[33] = {0};
            const char* ssid_start = essid_marker + 7;
            size_t ssid_len = strlen(ssid_start);
            if(ssid_len >= sizeof(ssid)) ssid_len = sizeof(ssid) - 1;
            memcpy(ssid, ssid_start, ssid_len);
            ssid[ssid_len] = '\0';
            while(ssid_len > 0 && (ssid[ssid_len - 1] == ' ' || ssid[ssid_len - 1] == '\r')) {
                ssid[--ssid_len] = '\0';
            }

            /* Evil Twin: someone broadcasting the honeypot SSID */
            bool evil_twin = (ssid[0] != '\0') && honeypot_ssid &&
                             (honeypot_ssid[0] != '\0') &&
                             (strcmp(ssid, honeypot_ssid) == 0);

            out->type = evil_twin ? GuardianEventTypeEvilTwin : GuardianEventTypeBeacon;
            strncpy(out->ssid, ssid, sizeof(out->ssid) - 1);
            memcpy(out->src_mac, src, 6);
            out->rssi = (int8_t)rssi;
            out->channel = (uint8_t)channel;
            return true;
        }
    not_beacon:;
    }

    // ── Pwnagotchi ────────────────────────────────────────────────────────
    // Format: "Pwnagotchi beacon detected!"
    if(strncmp(line, "Pwnagotchi", 10) == 0) {
        out->type = GuardianEventTypePwnagotchi;
        strncpy(out->ssid, "Pwnagotchi", sizeof(out->ssid) - 1);
        return true;
    }

    /* Unrecognised line */
    return false;
}
