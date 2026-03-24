#include "cli_bridge.h"
#include "config/config_manager.h"

#include <cli/cli.h>
#include <toolbox/stream/file_stream.h>
#include <furi.h>
#include <storage/storage.h>

#include <stdio.h>
#include <string.h>

#define CLI_BRIDGE_VERSION "1.0"
#define MAX_SESSION_NAME   64

struct CliBridge {
    Storage* storage;
    CliRegistry* cli;
    FuriMutex* mutex;  // held while a command executes; app waits on this before exit
    bool registered;
};

// ── Helpers ──────────────────────────────────────────────────────────────────

/** Extract a numeric field value from a JSON-ish string like "\"key\":123". */
static uint32_t extract_json_uint(const char* haystack, const char* key) {
    char pattern[32];
    snprintf(pattern, sizeof(pattern), "\"%s\":", key);
    const char* p = strstr(haystack, pattern);
    if(!p) return 0;
    p += strlen(pattern);
    return (uint32_t)strtoul(p, NULL, 10);
}

/** Read the last line of a file and extract SESSION_SUMMARY stats. */
static void read_session_summary(
    Storage* storage,
    const char* path,
    uint32_t* total_events,
    uint32_t* unique_macs,
    uint32_t* duration_sec) {

    *total_events = 0;
    *unique_macs = 0;
    *duration_sec = 0;

    Stream* stream = file_stream_alloc(storage);
    if(!file_stream_open(stream, path, FSAM_READ, FSOM_OPEN_EXISTING)) {
        stream_free(stream);
        return;
    }

    FuriString* line = furi_string_alloc();
    FuriString* last_line = furi_string_alloc();

    while(stream_read_line(stream, line)) {
        furi_string_set(last_line, line);
    }

    const char* last = furi_string_get_cstr(last_line);
    if(strstr(last, "SESSION_SUMMARY")) {
        *total_events = extract_json_uint(last, "total_events");
        *unique_macs = extract_json_uint(last, "unique_macs");
        *duration_sec = extract_json_uint(last, "duration_sec");
    }

    furi_string_free(last_line);
    furi_string_free(line);
    stream_free(stream);
}

// ── Command: gs_hello ────────────────────────────────────────────────────────

static void gs_hello_handler(PipeSide* pipe, FuriString* args, void* context) {
    UNUSED(pipe);
    UNUSED(args);
    CliBridge* bridge = context;

    furi_mutex_acquire(bridge->mutex, FuriWaitForever);
    printf("gs:hello:guardian_shield:%s\r\n", CLI_BRIDGE_VERSION);
    furi_mutex_release(bridge->mutex);
}

// ── Command: gs_list ─────────────────────────────────────────────────────────

static void gs_list_handler(PipeSide* pipe, FuriString* args, void* context) {
    UNUSED(pipe);
    UNUSED(args);
    CliBridge* bridge = context;

    furi_mutex_acquire(bridge->mutex, FuriWaitForever);

    printf("gs:list:start\r\n");

    File* dir = storage_file_alloc(bridge->storage);
    if(storage_dir_open(dir, GUARDIAN_SESSIONS_DIR)) {
        FileInfo info;
        char name[MAX_SESSION_NAME];

        while(storage_dir_read(dir, &info, name, sizeof(name))) {
            if(info.flags & FSF_DIRECTORY) continue;

            // Strip .ndjson extension for display name
            char display_name[MAX_SESSION_NAME];
            strncpy(display_name, name, sizeof(display_name) - 1);
            display_name[sizeof(display_name) - 1] = '\0';
            char* ext = strstr(display_name, ".ndjson");
            if(ext) *ext = '\0';

            // Read summary stats
            char path[128];
            snprintf(path, sizeof(path), "%s/%s", GUARDIAN_SESSIONS_DIR, name);

            uint32_t total_events, unique_macs, duration_sec;
            read_session_summary(
                bridge->storage, path, &total_events, &unique_macs, &duration_sec);

            printf("gs:session:%s:%lu:%lu:%lu:%lu\r\n",
                   display_name,
                   (unsigned long)total_events,
                   (unsigned long)unique_macs,
                   (unsigned long)duration_sec,
                   (unsigned long)info.size);
        }
    }
    storage_dir_close(dir);
    storage_file_free(dir);

    printf("gs:list:end\r\n");

    furi_mutex_release(bridge->mutex);
}

// ── Command: gs_pull ─────────────────────────────────────────────────────────

static void gs_pull_handler(PipeSide* pipe, FuriString* args, void* context) {
    UNUSED(pipe);
    CliBridge* bridge = context;

    furi_mutex_acquire(bridge->mutex, FuriWaitForever);

    // Trim whitespace from args
    furi_string_trim(args);
    const char* session_name = furi_string_get_cstr(args);

    if(furi_string_empty(args)) {
        printf("gs:error:missing_argument\r\n");
        furi_mutex_release(bridge->mutex);
        return;
    }

    char path[128];
    snprintf(path, sizeof(path), "%s/%s.ndjson", GUARDIAN_SESSIONS_DIR, session_name);

    // Check file exists and get size
    FileInfo info;
    if(storage_common_stat(bridge->storage, path, &info) != FSE_OK) {
        printf("gs:error:not_found\r\n");
        furi_mutex_release(bridge->mutex);
        return;
    }

    Stream* stream = file_stream_alloc(bridge->storage);
    if(!file_stream_open(stream, path, FSAM_READ, FSOM_OPEN_EXISTING)) {
        stream_free(stream);
        printf("gs:error:storage_error\r\n");
        furi_mutex_release(bridge->mutex);
        return;
    }

    printf("gs:pull:start:%s:%lu\r\n", session_name, (unsigned long)info.size);

    // Stream file contents line by line
    FuriString* line = furi_string_alloc();
    while(stream_read_line(stream, line)) {
        // stream_read_line includes the trailing \n — print as-is
        printf("%s", furi_string_get_cstr(line));
    }
    furi_string_free(line);

    stream_free(stream);

    printf("gs:pull:end:%s\r\n", session_name);

    furi_mutex_release(bridge->mutex);
}

// ── Command: gs_delete ───────────────────────────────────────────────────────

static void gs_delete_handler(PipeSide* pipe, FuriString* args, void* context) {
    UNUSED(pipe);
    CliBridge* bridge = context;

    furi_mutex_acquire(bridge->mutex, FuriWaitForever);

    furi_string_trim(args);
    const char* session_name = furi_string_get_cstr(args);

    if(furi_string_empty(args)) {
        printf("gs:error:missing_argument\r\n");
        furi_mutex_release(bridge->mutex);
        return;
    }

    char path[128];
    snprintf(path, sizeof(path), "%s/%s.ndjson", GUARDIAN_SESSIONS_DIR, session_name);

    if(storage_simply_remove(bridge->storage, path)) {
        printf("gs:delete:ok:%s\r\n", session_name);
    } else {
        printf("gs:error:not_found\r\n");
    }

    furi_mutex_release(bridge->mutex);
}

// ── Public API ───────────────────────────────────────────────────────────────

CliBridge* cli_bridge_alloc(Storage* storage) {
    CliBridge* bridge = malloc(sizeof(CliBridge));
    memset(bridge, 0, sizeof(CliBridge));
    bridge->storage = storage;
    bridge->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    return bridge;
}

void cli_bridge_free(CliBridge* bridge) {
    furi_assert(!bridge->registered);  // must unregister before free
    furi_mutex_free(bridge->mutex);
    free(bridge);
}

void cli_bridge_register(CliBridge* bridge) {
    if(bridge->registered) return;

    bridge->cli = furi_record_open(RECORD_CLI);

    cli_registry_add_command(bridge->cli, "gs_hello",  CliCommandFlagParallelSafe, gs_hello_handler,  bridge);
    cli_registry_add_command(bridge->cli, "gs_list",   CliCommandFlagParallelSafe, gs_list_handler,   bridge);
    cli_registry_add_command(bridge->cli, "gs_pull",   CliCommandFlagParallelSafe, gs_pull_handler,   bridge);
    cli_registry_add_command(bridge->cli, "gs_delete", CliCommandFlagParallelSafe, gs_delete_handler, bridge);

    bridge->registered = true;
}

void cli_bridge_unregister(CliBridge* bridge) {
    if(!bridge->registered) return;

    // Wait for any in-flight command to finish
    furi_mutex_acquire(bridge->mutex, FuriWaitForever);
    furi_mutex_release(bridge->mutex);

    cli_registry_delete_command(bridge->cli, "gs_hello");
    cli_registry_delete_command(bridge->cli, "gs_list");
    cli_registry_delete_command(bridge->cli, "gs_pull");
    cli_registry_delete_command(bridge->cli, "gs_delete");

    furi_record_close(RECORD_CLI);
    bridge->cli = NULL;
    bridge->registered = false;
}
