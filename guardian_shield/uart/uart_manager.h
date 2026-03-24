#pragma once

#include "guardian_shield.h"

typedef struct UartManager UartManager;

typedef void (*UartEventCallback)(GuardianEvent* event, void* context);

UartManager* uart_manager_alloc(void);
void uart_manager_free(UartManager* mgr);
void uart_manager_set_event_callback(UartManager* mgr, UartEventCallback cb, void* ctx);
void uart_manager_set_honeypot_ssid(UartManager* mgr, const char* ssid);
void uart_manager_start(UartManager* mgr);
void uart_manager_stop(UartManager* mgr);
void uart_manager_stop_scanning(UartManager* mgr);  // Scene-level: stop scan, keep UART alive
void uart_manager_send_command(UartManager* mgr, const char* cmd);
void uart_manager_configure_cycling(UartManager* mgr,
                                     bool sniff_probes, bool sniff_deauths,
                                     bool sniff_beacons, bool detect_pwnagotchi);
void uart_manager_start_cycling(UartManager* mgr);
void uart_manager_pin_mode(UartManager* mgr, uint32_t duration_ms);

// Discovery: sniff beacons for duration_ms then fire WorkerEvtDiscoveryDone
void uart_manager_start_discovery(UartManager* mgr, uint32_t duration_ms);
bool uart_manager_is_discovering(UartManager* mgr);

// Honeypot AP: broadcast a fake AP beacon with the given SSID
void uart_manager_start_honeypot_ap(UartManager* mgr, const char* ssid);
void uart_manager_stop_honeypot_ap(UartManager* mgr);

typedef enum {
    UartHealthOk,
    UartHealthChecking,
    UartHealthError,
} UartHealthStatus;

UartHealthStatus uart_manager_get_health(UartManager* mgr);
