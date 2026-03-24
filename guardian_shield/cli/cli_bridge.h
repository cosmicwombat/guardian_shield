#pragma once

#include <storage/storage.h>

typedef struct CliBridge CliBridge;

/** Allocate CLI bridge (does not register commands yet). */
CliBridge* cli_bridge_alloc(Storage* storage);

/** Free CLI bridge. Must call cli_bridge_unregister first. */
void cli_bridge_free(CliBridge* bridge);

/** Register gs_* CLI commands. Safe to call once after alloc. */
void cli_bridge_register(CliBridge* bridge);

/** Unregister CLI commands. Blocks until any in-flight command completes. */
void cli_bridge_unregister(CliBridge* bridge);
