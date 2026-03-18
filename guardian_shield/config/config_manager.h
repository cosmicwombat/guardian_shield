#pragma once

#include "guardian_shield.h"

#define GUARDIAN_DATA_DIR "/ext/apps_data/guardian_shield"
#define GUARDIAN_CONFIG_PATH GUARDIAN_DATA_DIR "/config.json"
#define GUARDIAN_WHITELIST_PATH GUARDIAN_DATA_DIR "/whitelist.json"
#define GUARDIAN_SESSIONS_DIR GUARDIAN_DATA_DIR "/sessions"

#define WHITELIST_MAX_ENTRIES 32

typedef struct {
    uint8_t mac[6];
    char label[32];
} WhitelistEntry;

typedef struct Whitelist {
    WhitelistEntry entries[WHITELIST_MAX_ENTRIES];
    uint8_t count;
} Whitelist;

bool config_manager_load(Storage* storage, GuardianConfig* config);
bool config_manager_save(Storage* storage, const GuardianConfig* config);
void config_manager_set_defaults(GuardianConfig* config);
bool whitelist_manager_load(Storage* storage, Whitelist* whitelist);
bool whitelist_manager_save(Storage* storage, const Whitelist* whitelist);
bool whitelist_manager_check(const Whitelist* whitelist, const uint8_t mac[6]);
bool whitelist_manager_add(Whitelist* whitelist, const uint8_t mac[6], const char* label);
void whitelist_manager_remove(Whitelist* whitelist, uint8_t index);
