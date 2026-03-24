#pragma once

#include "guardian_shield.h"

typedef struct EventLogger EventLogger;

EventLogger* event_logger_alloc(Storage* storage);
void event_logger_free(EventLogger* logger);
bool event_logger_start_session(EventLogger* logger);
void event_logger_log_event(EventLogger* logger, const GuardianEvent* event);
void event_logger_log_session_start(EventLogger* logger, const GuardianConfig* config);
void event_logger_end_session(EventLogger* logger, uint32_t total_events,
                               uint32_t unique_macs, uint32_t duration_sec);
const char* event_logger_get_session_name(EventLogger* logger);
