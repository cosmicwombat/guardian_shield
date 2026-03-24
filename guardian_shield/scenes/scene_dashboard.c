#include "guardian_shield.h"
#include "uart/uart_manager.h"
#include "subghz/subghz_monitor.h"
#include "ble/ble_scanner.h"
#include "engine/alert_engine.h"
#include "engine/mac_tracker.h"
#include "engine/threat_scorer.h"
#include "engine/baseline.h"
#include "logging/event_logger.h"
#include "config/config_manager.h"

#include <gui/view.h>
#include <furi.h>

// ── Constants ────────────────────────────────────────────────────────────────

#define DASHBOARD_MAX_EVENTS 8
#define REFRESH_INTERVAL_MS  200
#define CUSTOM_EVENT_REFRESH 1
#define DISCOVERY_DURATION_MS 15000  // 15s SSID discovery before threat monitoring

// ── Dashboard model ───────────────────────────────────────────────────────────

typedef struct {
    char lines[DASHBOARD_MAX_EVENTS][48];
    uint8_t line_count;
    uint8_t scroll_pos;
    uint32_t event_count;
    uint32_t unique_macs;
    uint16_t max_score;
    UartHealthStatus health;
    uint32_t baseline_remaining_sec;  // 0 = learning done
    bool discovering;                 // true during SSID discovery phase
} DashboardModel;

// ── Refresh timer ─────────────────────────────────────────────────────────────

// NOTE: refresh_timer, model_allocated, log_session_started are scene-local
// statics. Safe because: the dashboard scene can only be entered from the
// main thread, and on_exit always cleans up before any re-entry.
static FuriTimer* refresh_timer = NULL;
static bool model_allocated = false;
static bool log_session_started = false;

static void refresh_timer_callback(void* context) {
    GuardianApp* app = context;
    view_dispatcher_send_custom_event(app->view_dispatcher, CUSTOM_EVENT_REFRESH);
}

// ── Severity label helpers ────────────────────────────────────────────────────

static const char* severity_tag(GuardianSeverity sev) {
    switch(sev) {
    case GuardianSeverityLow:      return "!";
    case GuardianSeverityMedium:   return "!!";
    case GuardianSeverityHigh:     return "!!!";
    case GuardianSeverityCritical: return "!!!!";
    default:                       return "?";
    }
}

static const char* event_type_tag(GuardianEventType type) {
    switch(type) {
    case GuardianEventTypeBeacon:         return "BCN";
    case GuardianEventTypeProbeBroadcast: return "PRB";
    case GuardianEventTypeProbeDirected:  return "PRD";
    case GuardianEventTypeProbeScan:      return "SCN";
    case GuardianEventTypeDeauth:         return "DAT";
    case GuardianEventTypePwnagotchi:     return "PWN";
    case GuardianEventTypeEvilTwin:      return "ETW";
    case GuardianEventTypeRfSignal:       return "RFS";
    case GuardianEventTypeRfJamming:      return "JAM";
    case GuardianEventTypeBleDevice:      return "BLE";
    case GuardianEventTypeBleAirTag:      return "TAG";
    case GuardianEventTypeBleSpam:        return "BSP";
    default:                              return "UNK";
    }
}

// ── Draw callback ─────────────────────────────────────────────────────────────

static void dashboard_draw_callback(Canvas* canvas, void* model_ptr) {
    DashboardModel* m = model_ptr;

    canvas_clear(canvas);
    canvas_set_font(canvas, FontSecondary);

    // Status bar (y=8)
    const char* esp_status = (m->health == UartHealthOk) ? "ESP:OK" : "ESP:ERR";
    canvas_draw_str(canvas, 0, 8, esp_status);

    char stats_buf[32];
    if(m->discovering) {
        snprintf(stats_buf, sizeof(stats_buf), "SCANNING SSIDs...");
    } else if(m->baseline_remaining_sec > 0) {
        snprintf(stats_buf, sizeof(stats_buf), "LEARN:%lus",
                 (unsigned long)m->baseline_remaining_sec);
    } else {
        snprintf(stats_buf, sizeof(stats_buf), "Ev:%lu Sc:%u",
                 (unsigned long)m->event_count, (unsigned)m->max_score);
    }
    canvas_draw_str(canvas, 50, 8, stats_buf);

    // Separator
    canvas_draw_line(canvas, 0, 10, 127, 10);

    // MAC + event summary (y=19)
    char mac_buf[28];
    snprintf(mac_buf, sizeof(mac_buf), "MACs:%lu  Events:%lu",
             (unsigned long)m->unique_macs, (unsigned long)m->event_count);
    canvas_draw_str(canvas, 0, 19, mac_buf);

    // Separator
    canvas_draw_line(canvas, 0, 21, 127, 21);

    // Event feed: up to 5 lines (newest first, respecting scroll)
    for(uint8_t i = 0; i < 5; i++) {
        int16_t idx = (int16_t)m->line_count - 1 - (int16_t)m->scroll_pos - (int16_t)i;
        if(idx < 0) break;
        uint8_t y = 30 + i * 8;
        if(y > 63) break;
        canvas_draw_str(canvas, 0, y, m->lines[(uint8_t)idx]);
    }
}

// ── Input callback ────────────────────────────────────────────────────────────

static bool dashboard_input_callback(InputEvent* event, void* context) {
    GuardianApp* app = context;

    if(event->type != InputTypeShort && event->type != InputTypeRepeat) {
        return false;
    }

    // Let ViewDispatcher handle Back via navigation callback
    if(event->key == InputKeyBack) {
        return false;
    }

    if(event->key == InputKeyUp || event->key == InputKeyDown) {
        bool do_up   = (event->key == InputKeyUp);
        bool do_down = (event->key == InputKeyDown);
        with_view_model(
            app->dashboard_view,
            DashboardModel* m,
            {
                if(do_down && m->scroll_pos > 0) {
                    m->scroll_pos--;
                } else if(do_up) {
                    uint8_t max_scroll = (m->line_count > 5) ? (m->line_count - 5) : 0;
                    if(m->scroll_pos < max_scroll) {
                        m->scroll_pos++;
                    }
                }
            },
            true);
        return true;
    }

    return false;
}

// ── UART event callback (called from worker thread) ───────────────────────────
// NEVER touches the view. Pushes to app-level event queue only.

static void dashboard_uart_event_callback(GuardianEvent* event, void* context) {
    GuardianApp* app = context;

    // Skip raw/unparsed lines
    if(event->type == GuardianEventTypeCount) {
        return;
    }

    // Process through engine (app-private data, no view access)
    mac_tracker_update(app->mac_tracker, event);
    event->timestamp = furi_get_tick();

    // Learn during baseline phase
    if(baseline_is_learning(app->baseline)) {
        baseline_learn(app->baseline, event);
    }

    threat_scorer_score(event, app->mac_tracker, app->whitelist, app->baseline);

    // Push to queue — non-blocking, drops if full
    furi_message_queue_put(app->event_queue, event, 0);
}

// ── Sub-GHz event callback (called from monitor worker thread) ────────────────
// NEVER touches the view. Pushes to app-level event queue only.

static void dashboard_subghz_event_callback(GuardianEvent* event, void* context) {
    GuardianApp* app = context;

    event->timestamp = furi_get_tick();
    threat_scorer_score(event, app->mac_tracker, app->whitelist, app->baseline);

    // Push to queue — non-blocking, drops if full
    furi_message_queue_put(app->event_queue, event, 0);
}

// ── BLE event callback (called from scanner worker thread) ────────────────────
// NEVER touches the view. Pushes to app-level event queue only.

static void dashboard_ble_event_callback(GuardianEvent* event, void* context) {
    GuardianApp* app = context;

    event->timestamp = furi_get_tick();
    threat_scorer_score(event, app->mac_tracker, app->whitelist, app->baseline);

    // Push to queue — non-blocking, drops if full
    furi_message_queue_put(app->event_queue, event, 0);
}

// ── Scene handlers ────────────────────────────────────────────────────────────

void guardian_scene_dashboard_on_enter(void* context) {
    GuardianApp* app = context;

    // Configure the app-level view
    view_set_context(app->dashboard_view, app);
    view_set_draw_callback(app->dashboard_view, dashboard_draw_callback);
    view_set_input_callback(app->dashboard_view, dashboard_input_callback);

    // Allocate model only once (view persists for app lifetime)
    if(!model_allocated) {
        view_allocate_model(app->dashboard_view, ViewModelTypeLocking, sizeof(DashboardModel));
        model_allocated = true;
    }

    // Zero-initialise model
    with_view_model(
        app->dashboard_view,
        DashboardModel* m,
        {
            memset(m, 0, sizeof(DashboardModel));
            m->health = UartHealthChecking;
        },
        false);

    // Configure scanning
    if(app->config.honeypot.ssid[0] != '\0') {
        uart_manager_set_honeypot_ssid(app->uart_manager, app->config.honeypot.ssid);
    }

    uart_manager_configure_cycling(
        app->uart_manager,
        app->config.honeypot.sniff_probes,
        app->config.honeypot.sniff_deauths,
        app->config.honeypot.sniff_beacons,
        app->config.honeypot.detect_pwnagotchi);

    // Reset state from previous session
    mac_tracker_reset(app->mac_tracker);
    baseline_start_learning(app->baseline);
    GuardianEvent drain;
    while(furi_message_queue_get(app->event_queue, &drain, 0) == FuriStatusOk) {}

    // Register callbacks — worker threads deliver events to queue
    uart_manager_set_event_callback(app->uart_manager, dashboard_uart_event_callback, app);
    subghz_monitor_set_event_callback(app->subghz_monitor, dashboard_subghz_event_callback, app);
    ble_scanner_set_event_callback(app->ble_scanner, dashboard_ble_event_callback, app);

    // Start with SSID discovery phase (sniffbeacon for 15s)
    // then automatically transition to normal threat-monitoring cycling.
    // Honeypot broadcast is deferred until after discovery.
    uart_manager_start_discovery(app->uart_manager, DISCOVERY_DURATION_MS);
    subghz_monitor_start_scanning(app->subghz_monitor);
    ble_scanner_start_scanning(app->ble_scanner);

    // Start refresh timer — drains queue and redraws every 200ms
    refresh_timer = furi_timer_alloc(refresh_timer_callback, FuriTimerTypePeriodic, app);
    furi_timer_start(refresh_timer, REFRESH_INTERVAL_MS);

    // Reset runtime counters
    app->monitoring_active   = true;
    app->session_start_tick  = furi_get_tick();
    app->event_count         = 0;
    app->unique_mac_count    = 0;

    // Switch to dashboard view
    view_dispatcher_switch_to_view(app->view_dispatcher, GuardianViewDashboard);
}

bool guardian_scene_dashboard_on_event(void* context, SceneManagerEvent event) {
    GuardianApp* app = context;

    if(event.type == SceneManagerEventTypeCustom && event.event == CUSTOM_EVENT_REFRESH) {
        // Check if discovery phase just ended — start honeypot if configured
        bool was_discovering = uart_manager_is_discovering(app->uart_manager);
        // (discovery_timer fires WorkerEvtDiscoveryDone which clears the flag
        //  and starts cycling automatically inside the worker)

        // Auto-stop baseline learning after timeout
        if(app->baseline && baseline_is_learning(app->baseline) &&
           baseline_learning_remaining_sec(app->baseline) == 0) {
            baseline_stop_learning(app->baseline);
        }

        // Update discovery + baseline state in model
        bool discovering_now = uart_manager_is_discovering(app->uart_manager);
        if(was_discovering && !discovering_now) {
            // Discovery just ended — start honeypot if configured
            if(app->config.honeypot.broadcast && app->config.honeypot.ssid[0] != '\0') {
                uart_manager_start_honeypot_ap(app->uart_manager, app->config.honeypot.ssid);
            }
        }

        with_view_model(
            app->dashboard_view, DashboardModel* m, {
                m->baseline_remaining_sec = baseline_learning_remaining_sec(app->baseline);
                m->discovering = discovering_now;
            }, false);

        // Drain event queue and update model — all on main thread
        GuardianEvent ev;
        bool any_events = false;
        GuardianSeverity max_sev = GuardianSeverityNone;

        while(furi_message_queue_get(app->event_queue, &ev, 0) == FuriStatusOk) {
            any_events = true;

            // Log to SD — deferred start so it doesn't race with UART init
            if(!log_session_started) {
                event_logger_start_session(app->event_logger);
                event_logger_log_session_start(app->event_logger, &app->config);
                log_session_started = true;
            }

            // Assign monotonically increasing event ID on main thread
            ev.id = app->event_count++;
            event_logger_log_event(app->event_logger, &ev);

            with_view_model(
                app->dashboard_view,
                DashboardModel* m,
                {
                    char line[48];
                    if(ev.type == GuardianEventTypeRfSignal ||
                       ev.type == GuardianEventTypeRfJamming) {
                        // Sub-GHz: show frequency instead of MAC
                        snprintf(
                            line, sizeof(line), "[%s] %s %d.%dMHz %ddBm",
                            severity_tag(ev.severity),
                            event_type_tag(ev.type),
                            (int)(ev.frequency / 1000000),
                            (int)((ev.frequency % 1000000) / 100000),
                            (int)ev.rssi);
                    } else if(ev.type == GuardianEventTypeBleDevice ||
                              ev.type == GuardianEventTypeBleAirTag ||
                              ev.type == GuardianEventTypeBleSpam) {
                        // BLE: show device name (or ssid fallback) and RSSI
                        snprintf(
                            line, sizeof(line), "[%s] %s %s %ddBm",
                            severity_tag(ev.severity),
                            event_type_tag(ev.type),
                            ev.ble_name[0] ? ev.ble_name : ev.ssid,
                            (int)ev.rssi);
                    } else {
                        // WiFi: show MAC address
                        snprintf(
                            line, sizeof(line),
                            "[%s] %s %02X:%02X:%02X:%02X:%02X:%02X %d",
                            severity_tag(ev.severity),
                            event_type_tag(ev.type),
                            ev.src_mac[0], ev.src_mac[1], ev.src_mac[2],
                            ev.src_mac[3], ev.src_mac[4], ev.src_mac[5],
                            (int)ev.rssi);
                    }

                    if(m->line_count < DASHBOARD_MAX_EVENTS) {
                        memcpy(m->lines[m->line_count], line, sizeof(m->lines[0]));
                        m->line_count++;
                    } else {
                        memmove(m->lines[0], m->lines[1],
                                sizeof(m->lines[0]) * (DASHBOARD_MAX_EVENTS - 1));
                        memcpy(m->lines[DASHBOARD_MAX_EVENTS - 1], line, sizeof(m->lines[0]));
                    }

                    m->event_count++;
                    m->health = UartHealthOk;

                    if(ev.severity > max_sev) {
                        max_sev = ev.severity;
                    }
                    if(ev.score > m->max_score) {
                        m->max_score = ev.score;
                    }
                    m->unique_macs = mac_tracker_get_unique_count(app->mac_tracker);
                },
                false);  // batch: don't redraw per event
        }

        // Single redraw for all events this cycle
        if(any_events) {
            with_view_model(
                app->dashboard_view, DashboardModel* m, { UNUSED(m); }, true);
        }

        // Fire alert for highest severity this cycle
        if(max_sev > GuardianSeverityNone) {
            GuardianEvent alert_ev = {0};
            alert_ev.severity = max_sev;
            alert_engine_fire(app->alert_engine, &alert_ev, &app->config.alerts);
        }

        return true;
    }

    // Don't handle Back — let navigation callback pop scene naturally
    return false;
}

void guardian_scene_dashboard_on_exit(void* context) {
    GuardianApp* app = context;
    app->monitoring_active = false;

    // 1. Stop refresh timer — no more custom events
    if(refresh_timer) {
        furi_timer_stop(refresh_timer);
        furi_timer_free(refresh_timer);
        refresh_timer = NULL;
    }

    // 2. Clear callbacks — workers discard further data
    uart_manager_set_event_callback(app->uart_manager, NULL, NULL);
    subghz_monitor_set_event_callback(app->subghz_monitor, NULL, NULL);
    ble_scanner_set_event_callback(app->ble_scanner, NULL, NULL);

    // 3. Stop scanning (UART + Sub-GHz stay alive for app lifetime)
    uart_manager_stop_scanning(app->uart_manager);
    subghz_monitor_stop_scanning(app->subghz_monitor);
    ble_scanner_stop_scanning(app->ble_scanner);

    // 4. End log session
    if(log_session_started) {
        uint32_t duration_sec = 0;
        if(app->session_start_tick != 0) {
            duration_sec = (furi_get_tick() - app->session_start_tick) / 1000;
        }
        event_logger_end_session(
            app->event_logger,
            app->event_count,
            mac_tracker_get_unique_count(app->mac_tracker),
            duration_sec);
        log_session_started = false;
    }

    // View is NOT freed here — it's app-level, freed in guardian_app_free
}
