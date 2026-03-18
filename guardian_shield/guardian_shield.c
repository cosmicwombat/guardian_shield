#include "guardian_shield.h"

// ── Main menu scene ───────────────────────────────────────────────────────────

typedef enum {
    MainMenuIndexStartMonitoring = 0,
    MainMenuIndexAlertSettings,
    MainMenuIndexHoneypotConfig,
    MainMenuIndexWhitelist,
    MainMenuIndexViewLogs,
} MainMenuIndex;

static void main_menu_callback(void* context, uint32_t index) {
    UNUSED(context);
    UNUSED(index);
    // No-op for now — scene transitions will be wired up in later tasks
}

void guardian_scene_main_menu_on_enter(void* context) {
    GuardianApp* app = context;

    submenu_reset(app->submenu);
    submenu_set_header(app->submenu, "Guardian Shield");

    submenu_add_item(
        app->submenu, "Start Monitoring", MainMenuIndexStartMonitoring, main_menu_callback, app);
    submenu_add_item(
        app->submenu, "Alert Settings", MainMenuIndexAlertSettings, main_menu_callback, app);
    submenu_add_item(
        app->submenu, "Honeypot Config", MainMenuIndexHoneypotConfig, main_menu_callback, app);
    submenu_add_item(
        app->submenu, "Whitelist", MainMenuIndexWhitelist, main_menu_callback, app);
    submenu_add_item(
        app->submenu, "View Logs", MainMenuIndexViewLogs, main_menu_callback, app);

    view_dispatcher_switch_to_view(app->view_dispatcher, GuardianViewSubmenu);
}

bool guardian_scene_main_menu_on_event(void* context, SceneManagerEvent event) {
    UNUSED(context);
    UNUSED(event);
    return false;
}

void guardian_scene_main_menu_on_exit(void* context) {
    GuardianApp* app = context;
    submenu_reset(app->submenu);
}

// ── Scene handlers table ──────────────────────────────────────────────────────

static void (*const guardian_scene_on_enter_handlers[])(void*) = {
    [GuardianSceneMainMenu] = guardian_scene_main_menu_on_enter,
};

static bool (*const guardian_scene_on_event_handlers[])(void*, SceneManagerEvent) = {
    [GuardianSceneMainMenu] = guardian_scene_main_menu_on_event,
};

static void (*const guardian_scene_on_exit_handlers[])(void*) = {
    [GuardianSceneMainMenu] = guardian_scene_main_menu_on_exit,
};

static const SceneManagerHandlers guardian_scene_manager_handlers = {
    .on_enter_handlers = guardian_scene_on_enter_handlers,
    .on_event_handlers = guardian_scene_on_event_handlers,
    .on_exit_handlers = guardian_scene_on_exit_handlers,
    .scene_num = GuardianSceneCount,
};

// ── Back-event handler ────────────────────────────────────────────────────────

static bool guardian_custom_event_callback(void* context, uint32_t event) {
    GuardianApp* app = context;
    return scene_manager_handle_custom_event(app->scene_manager, event);
}

static bool guardian_back_event_callback(void* context) {
    GuardianApp* app = context;
    return scene_manager_handle_back_event(app->scene_manager);
}

// ── App lifecycle ─────────────────────────────────────────────────────────────

static GuardianApp* guardian_app_alloc(void) {
    GuardianApp* app = malloc(sizeof(GuardianApp));

    // Open system services
    app->gui = furi_record_open(RECORD_GUI);
    app->notifications = furi_record_open(RECORD_NOTIFICATION);
    app->storage = furi_record_open(RECORD_STORAGE);

    // Create ViewDispatcher
    app->view_dispatcher = view_dispatcher_alloc();
    view_dispatcher_set_event_callback_context(app->view_dispatcher, app);
    view_dispatcher_set_custom_event_callback(app->view_dispatcher, guardian_custom_event_callback);
    view_dispatcher_set_navigation_event_callback(
        app->view_dispatcher, guardian_back_event_callback);

    // Create SceneManager
    app->scene_manager =
        scene_manager_alloc(&guardian_scene_manager_handlers, app);

    // Create Submenu view
    app->submenu = submenu_alloc();
    view_dispatcher_add_view(
        app->view_dispatcher, GuardianViewSubmenu, submenu_get_view(app->submenu));

    // Attach dispatcher to GUI
    view_dispatcher_attach_to_gui(app->view_dispatcher, app->gui, ViewDispatcherTypeFullscreen);

    return app;
}

static void guardian_app_free(GuardianApp* app) {
    // Remove views before freeing
    view_dispatcher_remove_view(app->view_dispatcher, GuardianViewSubmenu);
    submenu_free(app->submenu);

    scene_manager_free(app->scene_manager);
    view_dispatcher_free(app->view_dispatcher);

    // Close system services
    furi_record_close(RECORD_STORAGE);
    furi_record_close(RECORD_NOTIFICATION);
    furi_record_close(RECORD_GUI);

    free(app);
}

// ── Entry point ───────────────────────────────────────────────────────────────

int32_t guardian_shield_app(void* p) {
    UNUSED(p);

    GuardianApp* app = guardian_app_alloc();

    scene_manager_next_scene(app->scene_manager, GuardianSceneMainMenu);
    view_dispatcher_run(app->view_dispatcher);

    guardian_app_free(app);

    return 0;
}
