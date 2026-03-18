#include "alert_engine.h"
#include <furi_hal_speaker.h>
#include <furi.h>

struct AlertEngine {
    NotificationApp* notifications;
};

AlertEngine* alert_engine_alloc(NotificationApp* notifications) {
    AlertEngine* engine = malloc(sizeof(AlertEngine));
    engine->notifications = notifications;
    return engine;
}

void alert_engine_free(AlertEngine* engine) {
    free(engine);
}

static bool should_alert(const AlertChannelConfig* channel, GuardianSeverity severity) {
    if(!channel->enabled) return false;
    if(severity == GuardianSeverityNone) return false;
    return severity >= channel->threshold;
}

static void fire_led(AlertEngine* engine, GuardianSeverity severity) {
    switch(severity) {
    case GuardianSeverityCritical:
        notification_message(engine->notifications, &sequence_blink_red_100);
        break;
    case GuardianSeverityHigh:
        notification_message(engine->notifications, &sequence_blink_yellow_100);
        break;
    case GuardianSeverityMedium:
        notification_message(engine->notifications, &sequence_blink_yellow_100);
        break;
    default:
        notification_message(engine->notifications, &sequence_blink_green_100);
        break;
    }
}

static void fire_vibration(AlertEngine* engine, GuardianSeverity severity) {
    if(severity >= GuardianSeverityCritical) {
        notification_message(engine->notifications, &sequence_double_vibro);
    } else {
        notification_message(engine->notifications, &sequence_single_vibro);
    }
}

static void fire_speaker(GuardianSeverity severity) {
    if(!furi_hal_speaker_acquire(1000)) {
        return;
    }

    const float freqs[] = {880.0f, 1100.0f, 1400.0f, 1760.0f};
    int repeats = (severity >= GuardianSeverityCritical) ? 3 : 1;

    for(int r = 0; r < repeats; r++) {
        for(int i = 0; i < 4; i++) {
            furi_hal_speaker_start(freqs[i], 1.0f);
            furi_delay_ms(125);
        }
        furi_hal_speaker_stop();
        if(r < repeats - 1) {
            furi_delay_ms(100);
        }
    }

    furi_hal_speaker_release();
}

void alert_engine_fire(AlertEngine* engine, const GuardianEvent* event, const AlertConfig* config) {
    if(event->severity == GuardianSeverityNone) return;

    if(should_alert(&config->led, event->severity)) {
        fire_led(engine, event->severity);
    }

    if(should_alert(&config->vibration, event->severity)) {
        fire_vibration(engine, event->severity);
    }

    if(should_alert(&config->speaker, event->severity)) {
        fire_speaker(event->severity);
    }
}
