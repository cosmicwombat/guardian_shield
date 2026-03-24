#pragma once

#include "guardian_shield.h"
#include "mac_tracker.h"
#include "baseline.h"

// Forward declaration — full definition in config/config_manager.h
typedef struct Whitelist Whitelist;

// Score an event: sets event->severity and event->score based on type + modifiers.
void threat_scorer_score(
    GuardianEvent* event,
    MacTracker* tracker,
    const Whitelist* whitelist,
    const Baseline* baseline);
