#pragma once

#include "guardian_shield.h"

typedef struct SubGhzMonitor SubGhzMonitor;

typedef void (*SubGhzEventCallback)(GuardianEvent* event, void* context);

SubGhzMonitor* subghz_monitor_alloc(void);
void subghz_monitor_free(SubGhzMonitor* monitor);

void subghz_monitor_set_event_callback(SubGhzMonitor* monitor, SubGhzEventCallback cb, void* ctx);

void subghz_monitor_start(SubGhzMonitor* monitor);
void subghz_monitor_stop(SubGhzMonitor* monitor);

// Scene-level: start/stop frequency scanning without tearing down radio
void subghz_monitor_start_scanning(SubGhzMonitor* monitor);
void subghz_monitor_stop_scanning(SubGhzMonitor* monitor);
