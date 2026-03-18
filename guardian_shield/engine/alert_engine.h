#pragma once

#include "guardian_shield.h"
#include <notification/notification_messages.h>

typedef struct AlertEngine AlertEngine;

AlertEngine* alert_engine_alloc(NotificationApp* notifications);
void alert_engine_free(AlertEngine* engine);
void alert_engine_fire(AlertEngine* engine, const GuardianEvent* event, const AlertConfig* config);
