#include "uart_manager.h"
#include "marauder_parser.h"
#include <furi_hal_serial.h>
#include <furi_hal_power.h>
#include <furi.h>

#define UART_BAUD 115200
#define RX_BUF_SIZE 1024
#define LINE_BUF_SIZE 256
#define CYCLE_INTERVAL_MS 30000
#define HEALTH_TIMEOUT_MS 30000

typedef enum {
    WorkerEvtStop = (1 << 0),
    WorkerEvtRxData = (1 << 1),
    WorkerEvtCycle = (1 << 3),
} WorkerEvtFlags;

typedef enum {
    SniffModeProbe,
    SniffModeDeauth,
    SniffModePwnagotchi,
    SniffModeBeacon,
    SniffModeCount,
} SniffMode;

struct UartManager {
    FuriHalSerialHandle* serial;
    FuriThread* worker_thread;
    FuriStreamBuffer* rx_stream;
    FuriTimer* cycle_timer;

    char honeypot_ssid[33];
    UartEventCallback event_cb;
    void* event_ctx;

    // Cycling state
    bool modes_enabled[SniffModeCount];
    SniffMode current_mode;
    bool cycling_active;
    uint32_t pin_until;

    // Health
    uint32_t last_rx_tick;
    UartHealthStatus health;
    uint8_t retry_count;
};

static const char* sniff_commands[] = {
    [SniffModeProbe] = "sniffprobe",
    [SniffModeDeauth] = "sniffdeauth",
    [SniffModePwnagotchi] = "sniffpwnagotchi",
    [SniffModeBeacon] = "sniffbeacon",
};

static void uart_rx_callback(FuriHalSerialHandle* handle, FuriHalSerialRxEvent event, void* context) {
    UartManager* mgr = context;
    if(event == FuriHalSerialRxEventData) {
        uint8_t data = furi_hal_serial_async_rx(handle);
        furi_stream_buffer_send(mgr->rx_stream, &data, 1, 0);
        furi_thread_flags_set(furi_thread_get_id(mgr->worker_thread), WorkerEvtRxData);
    }
}

static void cycle_timer_callback(void* context) {
    UartManager* mgr = context;
    furi_thread_flags_set(furi_thread_get_id(mgr->worker_thread), WorkerEvtCycle);
}

static void uart_tx(UartManager* mgr, const char* cmd) {
    size_t len = strlen(cmd);
    furi_hal_serial_tx(mgr->serial, (uint8_t*)cmd, len);
    furi_hal_serial_tx(mgr->serial, (uint8_t*)"\n", 1);
    furi_hal_serial_tx_wait_complete(mgr->serial);
}

static SniffMode next_enabled_mode(UartManager* mgr, SniffMode after) {
    for(int i = 1; i <= SniffModeCount; i++) {
        SniffMode m = (after + i) % SniffModeCount;
        if(mgr->modes_enabled[m]) return m;
    }
    return SniffModeProbe;
}

static int32_t uart_worker(void* context) {
    UartManager* mgr = context;
    char line_buf[LINE_BUF_SIZE];
    size_t line_pos = 0;
    uint8_t rx_buf[64];

    while(true) {
        uint32_t flags = furi_thread_flags_wait(
            WorkerEvtStop | WorkerEvtRxData | WorkerEvtCycle,
            FuriFlagWaitAny,
            100);

        if(flags == (uint32_t)FuriFlagErrorTimeout) goto health_check;
        if(flags & FuriFlagError) continue;

        if(flags & WorkerEvtStop) break;

        if(flags & WorkerEvtRxData) {
            size_t len;
            while((len = furi_stream_buffer_receive(mgr->rx_stream, rx_buf, sizeof(rx_buf), 0)) > 0) {
                mgr->last_rx_tick = furi_get_tick();
                mgr->health = UartHealthOk;
                mgr->retry_count = 0;

                for(size_t i = 0; i < len; i++) {
                    if(rx_buf[i] == '\n' || rx_buf[i] == '\r') {
                        if(line_pos > 0) {
                            line_buf[line_pos] = '\0';
                            GuardianEvent event = {0};
                            if(marauder_parse_line(line_buf, &event, mgr->honeypot_ssid)) {
                                if(mgr->event_cb) {
                                    mgr->event_cb(&event, mgr->event_ctx);
                                }
                            }
                            line_pos = 0;
                        }
                    } else if(line_pos < LINE_BUF_SIZE - 1) {
                        line_buf[line_pos++] = rx_buf[i];
                    }
                }
            }
        }

        if(flags & WorkerEvtCycle) {
            if(mgr->cycling_active) {
                if(mgr->pin_until > 0 && furi_get_tick() < mgr->pin_until) {
                    continue;
                }
                mgr->pin_until = 0;

                uart_tx(mgr, "stopscan");
                furi_delay_ms(200);

                mgr->current_mode = next_enabled_mode(mgr, mgr->current_mode);
                uart_tx(mgr, sniff_commands[mgr->current_mode]);
            }
        }

health_check:
        if(mgr->cycling_active && mgr->last_rx_tick > 0) {
            uint32_t elapsed = furi_get_tick() - mgr->last_rx_tick;
            if(elapsed > HEALTH_TIMEOUT_MS) {
                if(mgr->health != UartHealthError) {
                    mgr->health = UartHealthChecking;
                    mgr->retry_count++;

                    uart_tx(mgr, "stopscan");
                    furi_delay_ms(200);
                    uart_tx(mgr, sniff_commands[mgr->current_mode]);

                    if(mgr->retry_count >= 3) {
                        mgr->health = UartHealthError;
                        if(mgr->event_cb) {
                            GuardianEvent evt = {0};
                            evt.type = GuardianEventTypeConnectionLost;
                            mgr->event_cb(&evt, mgr->event_ctx);
                        }
                    }
                }
            }
        }
    }

    return 0;
}

UartManager* uart_manager_alloc(void) {
    UartManager* mgr = malloc(sizeof(UartManager));
    memset(mgr, 0, sizeof(UartManager));

    mgr->rx_stream = furi_stream_buffer_alloc(RX_BUF_SIZE, 1);
    mgr->cycle_timer = furi_timer_alloc(cycle_timer_callback, FuriTimerTypePeriodic, mgr);

    mgr->modes_enabled[SniffModeProbe] = true;

    return mgr;
}

void uart_manager_free(UartManager* mgr) {
    furi_timer_free(mgr->cycle_timer);
    furi_stream_buffer_free(mgr->rx_stream);
    free(mgr);
}

void uart_manager_set_event_callback(UartManager* mgr, UartEventCallback cb, void* ctx) {
    mgr->event_cb = cb;
    mgr->event_ctx = ctx;
}

void uart_manager_set_honeypot_ssid(UartManager* mgr, const char* ssid) {
    if(ssid) {
        strncpy(mgr->honeypot_ssid, ssid, sizeof(mgr->honeypot_ssid) - 1);
        mgr->honeypot_ssid[sizeof(mgr->honeypot_ssid) - 1] = '\0';
    } else {
        mgr->honeypot_ssid[0] = '\0';
    }
}

void uart_manager_start(UartManager* mgr) {
    if(!furi_hal_power_is_otg_enabled()) {
        furi_hal_power_enable_otg();
    }
    furi_delay_ms(1000);

    mgr->serial = furi_hal_serial_control_acquire(FuriHalSerialIdUsart);
    furi_hal_serial_init(mgr->serial, UART_BAUD);

    mgr->worker_thread = furi_thread_alloc_ex("GuardianUart", 2048, uart_worker, mgr);
    furi_thread_start(mgr->worker_thread);

    furi_hal_serial_async_rx_start(mgr->serial, uart_rx_callback, mgr, false);

    uart_tx(mgr, "stopscan");
    furi_delay_ms(500);

    mgr->last_rx_tick = furi_get_tick();
}

void uart_manager_stop(UartManager* mgr) {
    furi_timer_stop(mgr->cycle_timer);
    mgr->cycling_active = false;

    uart_tx(mgr, "stopscan");
    furi_delay_ms(200);

    furi_thread_flags_set(furi_thread_get_id(mgr->worker_thread), WorkerEvtStop);
    furi_thread_join(mgr->worker_thread);
    furi_thread_free(mgr->worker_thread);

    furi_hal_serial_async_rx_stop(mgr->serial);
    furi_hal_serial_deinit(mgr->serial);
    furi_hal_serial_control_release(mgr->serial);

    if(furi_hal_power_is_otg_enabled()) {
        furi_hal_power_disable_otg();
    }
}

void uart_manager_send_command(UartManager* mgr, const char* cmd) {
    uart_tx(mgr, cmd);
    furi_delay_ms(200);
}

void uart_manager_configure_cycling(UartManager* mgr,
                                     bool sniff_probes, bool sniff_deauths,
                                     bool sniff_beacons, bool detect_pwnagotchi) {
    mgr->modes_enabled[SniffModeProbe] = sniff_probes;
    mgr->modes_enabled[SniffModeDeauth] = sniff_deauths;
    mgr->modes_enabled[SniffModeBeacon] = sniff_beacons;
    mgr->modes_enabled[SniffModePwnagotchi] = detect_pwnagotchi;
}

void uart_manager_start_cycling(UartManager* mgr) {
    mgr->current_mode = next_enabled_mode(mgr, SniffModeCount - 1);
    uart_tx(mgr, sniff_commands[mgr->current_mode]);

    mgr->cycling_active = true;
    furi_timer_start(mgr->cycle_timer, CYCLE_INTERVAL_MS);
}

void uart_manager_pin_mode(UartManager* mgr, uint32_t duration_ms) {
    mgr->pin_until = furi_get_tick() + duration_ms;
}

UartHealthStatus uart_manager_get_health(UartManager* mgr) {
    return mgr->health;
}
