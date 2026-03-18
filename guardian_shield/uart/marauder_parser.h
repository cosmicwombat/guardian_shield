#pragma once

#include "guardian_shield.h"
#include <stdbool.h>

/**
 * Parse a single line of Marauder serial output into a GuardianEvent.
 *
 * @param line      Null-terminated input line from the serial port.
 * @param out       Pointer to a GuardianEvent to populate on success.
 * @param honeypot_ssid  The configured honeypot SSID (used to classify probes).
 *                       Pass NULL or "" to treat all probes as broadcast.
 * @return true if the line was recognised and *out was populated,
 *         false if the line should be ignored.
 */
bool marauder_parse_line(const char* line, GuardianEvent* out, const char* honeypot_ssid);
