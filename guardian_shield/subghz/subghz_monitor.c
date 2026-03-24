#include "subghz_monitor.h"
#include <furi.h>
#include <furi_hal.h>
#include <lib/subghz/devices/cc1101_configs.h>

// ── Constants ────────────────────────────────────────────────────────────────

#define SUBGHZ_WORKER_STACK_SIZE 2048
#define SUBGHZ_DWELL_TIME_MS     2000  // Listen on each frequency for 2 seconds
#define SUBGHZ_RSSI_THRESHOLD   -85.0f // Signal detection threshold (dBm) — low for sensitivity
#define SUBGHZ_JAM_THRESHOLD    -60.0f // Jamming threshold (dBm)
#define SUBGHZ_JAM_DURATION_MS   5000  // Sustained high RSSI = jamming
#define SUBGHZ_RSSI_POLL_MS       200  // RSSI polling interval

typedef enum {
    MonitorEvtStop = (1 << 0),
    MonitorEvtStartScan = (1 << 1),
    MonitorEvtCycle = (1 << 2),
} MonitorEvtFlags;

// ── Monitored frequencies ────────────────────────────────────────────────────

static const uint32_t monitored_freqs[] = {
    315000000,  // 315 MHz — car keys (North America)
    433920000,  // 433.92 MHz — remotes, sensors, car keys (Europe/Asia)
    868350000,  // 868.35 MHz — EU ISM band
    915000000,  // 915 MHz — US ISM band
};
#define NUM_FREQS (sizeof(monitored_freqs) / sizeof(monitored_freqs[0]))

// ── Module struct ────────────────────────────────────────────────────────────

struct SubGhzMonitor {
    FuriThread* worker_thread;
    FuriTimer* cycle_timer;

    SubGhzEventCallback event_cb;
    void* event_ctx;

    // Scanning state
    bool scanning_active;
    bool running;
    bool radio_initialized;
    uint8_t current_freq_idx;

    // Jamming detection
    uint32_t jam_start_tick;
    bool jam_detected;
};

// ── Timer callback ───────────────────────────────────────────────────────────

static void subghz_cycle_timer_callback(void* context) {
    SubGhzMonitor* monitor = context;
    if(monitor->worker_thread) {
        furi_thread_flags_set(furi_thread_get_id(monitor->worker_thread), MonitorEvtCycle);
    }
}

// ── Radio helpers (must only be called from worker thread) ────────────────────

static void radio_setup_frequency(SubGhzMonitor* monitor, uint8_t freq_idx) {
    furi_hal_subghz_idle();
    monitor->current_freq_idx = freq_idx;
    furi_hal_subghz_set_frequency_and_path(monitored_freqs[freq_idx]);
    furi_hal_subghz_rx();

    // Reset jamming detection for new frequency
    monitor->jam_start_tick = 0;
    monitor->jam_detected = false;
}

// ── Worker thread ────────────────────────────────────────────────────────────
// ALL radio operations happen on this thread — no main-thread radio access.

static int32_t subghz_monitor_worker(void* context) {
    SubGhzMonitor* monitor = context;

    while(true) {
        uint32_t flags = furi_thread_flags_wait(
            MonitorEvtStop | MonitorEvtStartScan | MonitorEvtCycle,
            FuriFlagWaitAny,
            monitor->scanning_active ? SUBGHZ_RSSI_POLL_MS : 500);

        if(!(flags & FuriFlagError) && (flags & MonitorEvtStop)) break;

        // Handle scan start request (from main thread via flag)
        if(!(flags & FuriFlagError) && (flags & MonitorEvtStartScan)) {
            // Initialize radio on first use
            if(!monitor->radio_initialized) {
                furi_hal_subghz_reset();
                furi_hal_subghz_idle();
                furi_hal_subghz_load_custom_preset(
                    subghz_device_cc1101_preset_ook_650khz_async_regs);
                monitor->radio_initialized = true;
            }

            // Start on first frequency
            radio_setup_frequency(monitor, 0);
            monitor->scanning_active = true;
        }

        if(!monitor->scanning_active) continue;

        // Handle frequency cycling
        if(!(flags & FuriFlagError) && (flags & MonitorEvtCycle)) {
            uint8_t next = (monitor->current_freq_idx + 1) % NUM_FREQS;
            radio_setup_frequency(monitor, next);
        }

        // Poll RSSI on current frequency
        float rssi = furi_hal_subghz_get_rssi();

        if(rssi > SUBGHZ_RSSI_THRESHOLD) {
            uint32_t now = furi_get_tick();
            uint32_t freq = monitored_freqs[monitor->current_freq_idx];

            // Check for jamming (sustained high RSSI)
            if(rssi > SUBGHZ_JAM_THRESHOLD) {
                if(monitor->jam_start_tick == 0) {
                    monitor->jam_start_tick = now;
                } else if(!monitor->jam_detected &&
                          (now - monitor->jam_start_tick) > SUBGHZ_JAM_DURATION_MS) {
                    monitor->jam_detected = true;

                    if(monitor->event_cb) {
                        GuardianEvent evt = {0};
                        evt.type = GuardianEventTypeRfJamming;
                        evt.rssi = (int8_t)rssi;
                        evt.frequency = freq;
                        evt.timestamp = now;
                        snprintf(evt.ssid, sizeof(evt.ssid), "%d.%dMHz JAM",
                                 (int)(freq / 1000000), (int)((freq % 1000000) / 100000));
                        monitor->event_cb(&evt, monitor->event_ctx);
                    }
                }
            } else {
                monitor->jam_start_tick = 0;
                monitor->jam_detected = false;
            }

            // Report signal detection (not during active jamming — already reported)
            if(monitor->event_cb && !monitor->jam_detected) {
                GuardianEvent evt = {0};
                evt.type = GuardianEventTypeRfSignal;
                evt.rssi = (int8_t)rssi;
                evt.frequency = freq;
                evt.timestamp = now;
                snprintf(evt.ssid, sizeof(evt.ssid), "%d.%dMHz",
                         (int)(freq / 1000000), (int)((freq % 1000000) / 100000));
                monitor->event_cb(&evt, monitor->event_ctx);
            }
        } else {
            // RSSI below threshold — reset jamming timer
            monitor->jam_start_tick = 0;
            monitor->jam_detected = false;
        }
    }

    if(monitor->radio_initialized) {
        furi_hal_subghz_idle();
        furi_hal_subghz_sleep();
        monitor->radio_initialized = false;
    }

    return 0;
}

// ── Public API ───────────────────────────────────────────────────────────────

SubGhzMonitor* subghz_monitor_alloc(void) {
    SubGhzMonitor* monitor = malloc(sizeof(SubGhzMonitor));
    memset(monitor, 0, sizeof(SubGhzMonitor));

    monitor->cycle_timer = furi_timer_alloc(
        subghz_cycle_timer_callback, FuriTimerTypePeriodic, monitor);

    return monitor;
}

void subghz_monitor_free(SubGhzMonitor* monitor) {
    if(monitor->running) {
        subghz_monitor_stop(monitor);
    }
    furi_timer_free(monitor->cycle_timer);
    free(monitor);
}

void subghz_monitor_set_event_callback(
    SubGhzMonitor* monitor,
    SubGhzEventCallback cb,
    void* ctx) {
    monitor->event_cb = cb;
    monitor->event_ctx = ctx;
}

void subghz_monitor_start(SubGhzMonitor* monitor) {
    if(monitor->running) return;

    monitor->worker_thread = furi_thread_alloc_ex(
        "GuardianSubGhz", SUBGHZ_WORKER_STACK_SIZE, subghz_monitor_worker, monitor);
    furi_thread_start(monitor->worker_thread);

    monitor->running = true;
}

void subghz_monitor_stop(SubGhzMonitor* monitor) {
    if(!monitor->running) return;

    furi_timer_stop(monitor->cycle_timer);
    monitor->scanning_active = false;

    furi_thread_flags_set(furi_thread_get_id(monitor->worker_thread), MonitorEvtStop);
    furi_thread_join(monitor->worker_thread);
    furi_thread_free(monitor->worker_thread);
    monitor->worker_thread = NULL;

    monitor->running = false;
}

// Scene-level: signal worker to start scanning (all radio ops on worker thread)
void subghz_monitor_start_scanning(SubGhzMonitor* monitor) {
    if(!monitor->running) return;

    furi_thread_flags_set(furi_thread_get_id(monitor->worker_thread), MonitorEvtStartScan);
    furi_timer_start(monitor->cycle_timer, SUBGHZ_DWELL_TIME_MS);
}

// Scene-level: stop scanning without tearing down worker
void subghz_monitor_stop_scanning(SubGhzMonitor* monitor) {
    furi_timer_stop(monitor->cycle_timer);
    monitor->scanning_active = false;
    // Worker will see scanning_active=false and stop polling
}
