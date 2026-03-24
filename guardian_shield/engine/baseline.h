#pragma once

#include "guardian_shield.h"
#include <stdbool.h>
#include <stdint.h>

typedef struct Baseline Baseline;

Baseline* baseline_alloc(void);
void baseline_free(Baseline* bl);
void baseline_reset(Baseline* bl);

// Learning phase: record observed SSIDs and MACs
void baseline_learn(Baseline* bl, const GuardianEvent* event);

// Query: check if SSID or MAC is new (not seen during learning)
bool baseline_is_new_ssid(const Baseline* bl, const char* ssid);
bool baseline_is_new_mac(const Baseline* bl, const uint8_t mac[6]);

// Learning lifecycle
void baseline_start_learning(Baseline* bl);
void baseline_stop_learning(Baseline* bl);
bool baseline_is_learning(const Baseline* bl);
bool baseline_is_active(const Baseline* bl);  // true after learning phase ended

// How many seconds remain in learning phase (0 if done)
uint32_t baseline_learning_remaining_sec(const Baseline* bl);
