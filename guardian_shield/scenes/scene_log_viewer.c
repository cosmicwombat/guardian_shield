#include "guardian_shield.h"
#include "config/config_manager.h"
#include <storage/storage.h>
#include <toolbox/stream/file_stream.h>

#define MAX_SESSIONS 20
#define INDEX_DELETE_ALL  0xFFFF

static char session_files[MAX_SESSIONS][64];
static uint8_t session_count;
static FuriString* detail_text;

// Forward declarations
static void log_viewer_callback(void* context, uint32_t index);
static void delete_all_callback(void* context, uint32_t index);

static void load_session_list(GuardianApp* app) {
    session_count = 0;
    File* dir = storage_file_alloc(app->storage);

    if(storage_dir_open(dir, GUARDIAN_SESSIONS_DIR)) {
        FileInfo info;
        char name[64];
        while(storage_dir_read(dir, &info, name, sizeof(name)) && session_count < MAX_SESSIONS) {
            if(!(info.flags & FSF_DIRECTORY)) {
                strncpy(session_files[session_count], name, sizeof(session_files[0]) - 1);
                session_count++;
            }
        }
    }
    storage_dir_close(dir);
    storage_file_free(dir);
}

void guardian_scene_log_viewer_on_enter(void* context) {
    GuardianApp* app = context;
    submenu_reset(app->submenu);
    submenu_set_header(app->submenu, "Session Logs");

    load_session_list(app);

    if(session_count == 0) {
        submenu_add_item(app->submenu, "No sessions found", 0, NULL, NULL);
    } else {
        for(int i = 0; i < session_count; i++) {
            submenu_add_item(app->submenu, session_files[i], i, log_viewer_callback, app);
        }
        submenu_add_item(app->submenu, "[Delete All Sessions]", INDEX_DELETE_ALL, delete_all_callback, app);
    }

    view_dispatcher_switch_to_view(app->view_dispatcher, GuardianViewSubmenu);
}

bool guardian_scene_log_viewer_on_event(void* context, SceneManagerEvent event) {
    UNUSED(context);
    UNUSED(event);
    return false;
}

void guardian_scene_log_viewer_on_exit(void* context) {
    GuardianApp* app = context;
    submenu_reset(app->submenu);
}

// ── Delete helpers ────────────────────────────────────────────────────────────

static void delete_session_file(Storage* storage, const char* filename) {
    char path[128];
    // filename is always <= 63 chars (from session_files[][64])
    snprintf(path, sizeof(path), "%s/%.63s", GUARDIAN_SESSIONS_DIR, filename);
    storage_simply_remove(storage, path);
}

static void delete_all_sessions(Storage* storage) {
    File* dir = storage_file_alloc(storage);
    // Collect names first — can't delete while iterating
    char names[MAX_SESSIONS][64];
    uint8_t count = 0;

    if(storage_dir_open(dir, GUARDIAN_SESSIONS_DIR)) {
        FileInfo info;
        char name[64];
        while(storage_dir_read(dir, &info, name, sizeof(name)) && count < MAX_SESSIONS) {
            if(!(info.flags & FSF_DIRECTORY)) {
                strncpy(names[count], name, sizeof(names[0]) - 1);
                names[count][sizeof(names[0]) - 1] = '\0';
                count++;
            }
        }
    }
    storage_dir_close(dir);
    storage_file_free(dir);

    for(uint8_t i = 0; i < count; i++) {
        delete_session_file(storage, names[i]);
    }
}

static void delete_all_callback(void* context, uint32_t index) {
    UNUSED(index);
    GuardianApp* app = context;

    delete_all_sessions(app->storage);

    // Re-enter scene to refresh the list
    scene_manager_previous_scene(app->scene_manager);
    scene_manager_next_scene(app->scene_manager, GuardianSceneLogViewer);
}

// ── Log Detail ───────────────────────────────────────────────────────────────

static void log_viewer_callback(void* context, uint32_t index) {
    GuardianApp* app = context;
    if(index >= session_count) return;

    // Store selected index for the detail scene
    scene_manager_set_scene_state(app->scene_manager, GuardianSceneLogViewer, index);
    scene_manager_next_scene(app->scene_manager, GuardianSceneLogDetail);
}

void guardian_scene_log_detail_on_enter(void* context) {
    GuardianApp* app = context;
    uint32_t index = scene_manager_get_scene_state(app->scene_manager, GuardianSceneLogViewer);

    if(index >= session_count) {
        scene_manager_previous_scene(app->scene_manager);
        return;
    }

    char path[128];
    snprintf(path, sizeof(path), "%s/%s", GUARDIAN_SESSIONS_DIR, session_files[index]);

    detail_text = furi_string_alloc();
    furi_string_printf(detail_text, "Session: %s\n\n", session_files[index]);

    // Read file and find SESSION_SUMMARY line (last line)
    Stream* stream = file_stream_alloc(app->storage);
    if(file_stream_open(stream, path, FSAM_READ, FSOM_OPEN_EXISTING)) {
        FuriString* line = furi_string_alloc();
        FuriString* last_line = furi_string_alloc();
        uint32_t line_count = 0;

        while(stream_read_line(stream, line)) {
            line_count++;
            furi_string_set(last_line, line);
        }

        furi_string_cat_printf(detail_text, "Total lines: %lu\n", (unsigned long)line_count);

        // Try to parse summary from last line
        const char* last = furi_string_get_cstr(last_line);
        if(strstr(last, "SESSION_SUMMARY")) {
            // Extract fields manually
            const char* te = strstr(last, "\"total_events\":");
            const char* um = strstr(last, "\"unique_macs\":");
            const char* ds = strstr(last, "\"duration_sec\":");
            if(te) furi_string_cat_printf(detail_text, "Events: %.10s\n", te + 15);
            if(um) furi_string_cat_printf(detail_text, "Unique MACs: %.10s\n", um + 14);
            if(ds) furi_string_cat_printf(detail_text, "Duration: %.10s sec\n", ds + 15);
        } else {
            furi_string_cat_printf(detail_text, "(Session still active or no summary)");
        }

        furi_string_free(last_line);
        furi_string_free(line);
    } else {
        furi_string_cat_printf(detail_text, "Could not open file");
    }
    stream_free(stream);

    text_box_reset(app->text_box);
    text_box_set_text(app->text_box, furi_string_get_cstr(detail_text));
    view_dispatcher_switch_to_view(app->view_dispatcher, GuardianViewTextBox);
}

bool guardian_scene_log_detail_on_event(void* context, SceneManagerEvent event) {
    GuardianApp* app = context;

    // Long-press OK on detail view = delete this session
    if(event.type == SceneManagerEventTypeCustom && event.event == 1) {
        uint32_t index = scene_manager_get_scene_state(app->scene_manager, GuardianSceneLogViewer);
        if(index < session_count) {
            delete_session_file(app->storage, session_files[index]);
        }
        // Pop back to log list and refresh
        scene_manager_previous_scene(app->scene_manager);
        scene_manager_previous_scene(app->scene_manager);
        scene_manager_next_scene(app->scene_manager, GuardianSceneLogViewer);
        return true;
    }

    return false;
}

void guardian_scene_log_detail_on_exit(void* context) {
    GuardianApp* app = context;
    text_box_reset(app->text_box);
    if(detail_text) {
        furi_string_free(detail_text);
        detail_text = NULL;
    }
}
