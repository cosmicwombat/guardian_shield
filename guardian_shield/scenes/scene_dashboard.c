#include "guardian_shield.h"
#include "uart/uart_manager.h"
#include "engine/alert_engine.h"
#include "engine/mac_tracker.h"
#include "engine/threat_scorer.h"
#include "logging/event_logger.h"
#include "config/config_manager.h"

#include <gui/view.h>
#include <furi.h>

// ── Dashboard model ───────────────────────────────────────────────────────────

#define DASHBOARD_MAX_EVENTS 8

typedef struct {
    char lines[DASHBOARD_MAX_EVENTS][48]; // Pre-formatted display lines
    uint8_t line_count;
    uint8_t scroll_pos;
    uint32_t event_count;
    uint32_t unique_macs;
    uint16_t max_score;
    UartHealthStatus health;
} DashboardModel;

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
    default:                              return "UNK";
    }
}

// ── Draw callback ─────────────────────────────────────────────────────────────

static void dashboard_draw_callback(Canvas* canvas, void* model_ptr) {
    DashboardModel* m = model_ptr;

    canvas_clear(canvas);
    canvas_set_font(canvas, FontSecondary);

    // Status bar line (y=8 baseline)
    const char* esp_status = (m->health == UartHealthOk) ? "ESP:OK" : "ESP:ERR";
    canvas_draw_str(canvas, 0, 8, esp_status);

    char stats_buf[24];
    snprintf(stats_buf, sizeof(stats_buf), "Ev:%lu Sc:%u",
             (unsigned long)m->event_count, (unsigned)m->max_score);
    canvas_draw_str(canvas, 50, 8, stats_buf);

    // Separator
    canvas_draw_line(canvas, 0, 10, 127, 10);

    // MAC + event count line (y=19)
    char mac_buf[28];
    snprintf(mac_buf, sizeof(mac_buf), "MACs:%lu  Events:%lu",
             (unsigned long)m->unique_macs, (unsigned long)m->event_count);
    canvas_draw_str(canvas, 0, 19, mac_buf);

    // Separator
    canvas_draw_line(canvas, 0, 21, 127, 21);

    // Event feed: display up to 5 lines (newest first, respecting scroll_pos)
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

    if(event->key == InputKeyBack) {
        scene_manager_previous_scene(app->scene_manager);
        return true;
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

static void dashboard_uart_event_callback(GuardianEvent* event, void* context) {
    GuardianApp* app = context;

    // 1. Update MAC tracker — may promote type to PROBE_SCAN
    mac_tracker_update(app->mac_tracker, event);

    // 2. Set timestamp
    event->timestamp = furi_get_tick();

    // 3. Score the event
    threat_scorer_score(event, app->mac_tracker, app->whitelist);

    // 4. Fire alerts
    alert_engine_fire(app->alert_engine, event, &app->config.alerts);

    // 5. Log to NDJSON
    event_logger_log_event(app->event_logger, event);

    // 6. Update dashboard model (thread-safe via ViewModelTypeLocking)
    with_view_model(
        app->dashboard_view,
        DashboardModel* m,
        {
            char line[48];
            snprintf(
                line,
                sizeof(line),
                "[%s] %s %02X:%02X:%02X:%02X:%02X:%02X %d",
                severity_tag(event->severity),
                event_type_tag(event->type),
                event->src_mac[0], event->src_mac[1], event->src_mac[2],
                event->src_mac[3], event->src_mac[4], event->src_mac[5],
                (int)event->rssi);

            if(m->line_count < DASHBOARD_MAX_EVENTS) {
                memcpy(m->lines[m->line_count], line, sizeof(m->lines[0]));
                m->line_count++;
            } else {
                memmove(m->lines[0], m->lines[1], sizeof(m->lines[0]) * (DASHBOARD_MAX_EVENTS - 1));
                memcpy(m->lines[DASHBOARD_MAX_EVENTS - 1], line, sizeof(m->lines[0]));
            }

            m->event_count++;
            if(event->score > m->max_score) {
                m->max_score = event->score;
            }
            m->health = uart_manager_get_health(app->uart_manager);
        },
        true);

    // 7. Increment global counter
    app->event_count++;
}

// ── Scene handlers ────────────────────────────────────────────────────────────

void guardian_scene_dashboard_on_enter(void* context) {
    GuardianApp* app = context;

    // Allocate the custom view
    app->dashboard_view = view_alloc();
    view_set_context(app->dashboard_view, app);
    view_set_draw_callback(app->dashboard_view, dashboard_draw_callback);
    view_set_input_callback(app->dashboard_view, dashboard_input_callback);
    view_allocate_model(app->dashboard_view, ViewModelTypeLocking, sizeof(DashboardModel));

    // Zero-initialise model
    with_view_model(
        app->dashboard_view,
        DashboardModel* m,
        {
            memset(m, 0, sizeof(DashboardModel));
            m->health = UartHealthChecking;
        },
        false);

    // Register with view dispatcher
    view_dispatcher_add_view(app->view_dispatcher, GuardianViewDashboard, app->dashboard_view);

    // Configure UART
    uart_manager_set_event_callback(app->uart_manager, dashboard_uart_event_callback, app);

    if(app->config.honeypot.ssid[0] != '\0') {
        uart_manager_set_honeypot_ssid(app->uart_manager, app->config.honeypot.ssid);
    }

    uart_manager_configure_cycling(
        app->uart_manager,
        app->config.honeypot.sniff_probes,
        app->config.honeypot.sniff_deauths,
        app->config.honeypot.sniff_beacons,
        app->config.honeypot.detect_pwnagotchi);

    // Start UART (powers on ESP32, starts serial)
    uart_manager_start(app->uart_manager);
    uart_manager_start_cycling(app->uart_manager);

    // Start logging session
    event_logger_start_session(app->event_logger);

    // Reset runtime counters
    app->monitoring_active   = true;
    app->session_start_tick  = furi_get_tick();
    app->event_count         = 0;
    app->unique_mac_count    = 0;

    // Switch to dashboard view
    view_dispatcher_switch_to_view(app->view_dispatcher, GuardianViewDashboard);
}

bool guardian_scene_dashboard_on_event(void* context, SceneManagerEvent event) {
    UNUSED(context);
    UNUSED(event);
    return false;
}

void guardian_scene_dashboard_on_exit(void* context) {
    GuardianApp* app = context;

    app->monitoring_active = false;

    // Stop UART (sends stopscan, powers off ESP32)
    uart_manager_stop(app->uart_manager);

    // Clear callback before view is freed to avoid dangling pointer
    uart_manager_set_event_callback(app->uart_manager, NULL, NULL);

    // End logger session with summary stats
    uint32_t duration_sec = 0;
    if(app->session_start_tick != 0) {
        duration_sec = (furi_get_tick() - app->session_start_tick) / 1000;
    }
    event_logger_end_session(
        app->event_logger,
        app->event_count,
        app->unique_mac_count,
        duration_sec);

    // Remove view from dispatcher and free
    view_dispatcher_remove_view(app->view_dispatcher, GuardianViewDashboard);
    view_free(app->dashboard_view);
    app->dashboard_view = NULL;
}
