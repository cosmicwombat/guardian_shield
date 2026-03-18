#include "guardian_shield.h"
#include "uart/uart_manager.h"
#include "engine/alert_engine.h"
#include "engine/mac_tracker.h"
#include "logging/event_logger.h"
#include "config/config_manager.h"

// ── Stub scene: Dashboard ─────────────────────────────────────────────────────

void guardian_scene_dashboard_on_enter(void* context) {
    GuardianApp* app = context;
    submenu_reset(app->submenu);
    submenu_set_header(app->submenu, "Dashboard");
    submenu_add_item(app->submenu, "Coming Soon", 0, NULL, NULL);
    view_dispatcher_switch_to_view(app->view_dispatcher, GuardianViewSubmenu);
}

bool guardian_scene_dashboard_on_event(void* context, SceneManagerEvent event) {
    UNUSED(context);
    UNUSED(event);
    return false;
}

void guardian_scene_dashboard_on_exit(void* context) {
    GuardianApp* app = context;
    submenu_reset(app->submenu);
}

// ── Stub scene: Alert Config ──────────────────────────────────────────────────

void guardian_scene_alert_config_on_enter(void* context) {
    GuardianApp* app = context;
    submenu_reset(app->submenu);
    submenu_set_header(app->submenu, "Alert Settings");
    submenu_add_item(app->submenu, "Coming Soon", 0, NULL, NULL);
    view_dispatcher_switch_to_view(app->view_dispatcher, GuardianViewSubmenu);
}

bool guardian_scene_alert_config_on_event(void* context, SceneManagerEvent event) {
    UNUSED(context);
    UNUSED(event);
    return false;
}

void guardian_scene_alert_config_on_exit(void* context) {
    GuardianApp* app = context;
    submenu_reset(app->submenu);
}

// ── Stub scene: Honeypot Config ───────────────────────────────────────────────

void guardian_scene_honeypot_config_on_enter(void* context) {
    GuardianApp* app = context;
    submenu_reset(app->submenu);
    submenu_set_header(app->submenu, "Honeypot Config");
    submenu_add_item(app->submenu, "Coming Soon", 0, NULL, NULL);
    view_dispatcher_switch_to_view(app->view_dispatcher, GuardianViewSubmenu);
}

bool guardian_scene_honeypot_config_on_event(void* context, SceneManagerEvent event) {
    UNUSED(context);
    UNUSED(event);
    return false;
}

void guardian_scene_honeypot_config_on_exit(void* context) {
    GuardianApp* app = context;
    submenu_reset(app->submenu);
}

// ── Stub scene: Whitelist ─────────────────────────────────────────────────────

void guardian_scene_whitelist_on_enter(void* context) {
    GuardianApp* app = context;
    submenu_reset(app->submenu);
    submenu_set_header(app->submenu, "Whitelist");
    submenu_add_item(app->submenu, "Coming Soon", 0, NULL, NULL);
    view_dispatcher_switch_to_view(app->view_dispatcher, GuardianViewSubmenu);
}

bool guardian_scene_whitelist_on_event(void* context, SceneManagerEvent event) {
    UNUSED(context);
    UNUSED(event);
    return false;
}

void guardian_scene_whitelist_on_exit(void* context) {
    GuardianApp* app = context;
    submenu_reset(app->submenu);
}

// ── Stub scene: Log Viewer ────────────────────────────────────────────────────

void guardian_scene_log_viewer_on_enter(void* context) {
    GuardianApp* app = context;
    submenu_reset(app->submenu);
    submenu_set_header(app->submenu, "View Logs");
    submenu_add_item(app->submenu, "Coming Soon", 0, NULL, NULL);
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

// ── Stub scene: Log Detail ────────────────────────────────────────────────────

void guardian_scene_log_detail_on_enter(void* context) {
    GuardianApp* app = context;
    submenu_reset(app->submenu);
    submenu_set_header(app->submenu, "Log Detail");
    submenu_add_item(app->submenu, "Coming Soon", 0, NULL, NULL);
    view_dispatcher_switch_to_view(app->view_dispatcher, GuardianViewSubmenu);
}

bool guardian_scene_log_detail_on_event(void* context, SceneManagerEvent event) {
    UNUSED(context);
    UNUSED(event);
    return false;
}

void guardian_scene_log_detail_on_exit(void* context) {
    GuardianApp* app = context;
    submenu_reset(app->submenu);
}

// ── Scene handler tables ──────────────────────────────────────────────────────

static void (*const guardian_scene_on_enter_handlers[GuardianSceneCount])(void*) = {
    [GuardianSceneMainMenu]      = guardian_scene_main_menu_on_enter,
    [GuardianSceneDashboard]     = guardian_scene_dashboard_on_enter,
    [GuardianSceneAlertConfig]   = guardian_scene_alert_config_on_enter,
    [GuardianSceneHoneypotConfig]= guardian_scene_honeypot_config_on_enter,
    [GuardianSceneWhitelist]     = guardian_scene_whitelist_on_enter,
    [GuardianSceneLogViewer]     = guardian_scene_log_viewer_on_enter,
    [GuardianSceneLogDetail]     = guardian_scene_log_detail_on_enter,
};

static bool (*const guardian_scene_on_event_handlers[GuardianSceneCount])(void*, SceneManagerEvent) = {
    [GuardianSceneMainMenu]      = guardian_scene_main_menu_on_event,
    [GuardianSceneDashboard]     = guardian_scene_dashboard_on_event,
    [GuardianSceneAlertConfig]   = guardian_scene_alert_config_on_event,
    [GuardianSceneHoneypotConfig]= guardian_scene_honeypot_config_on_event,
    [GuardianSceneWhitelist]     = guardian_scene_whitelist_on_event,
    [GuardianSceneLogViewer]     = guardian_scene_log_viewer_on_event,
    [GuardianSceneLogDetail]     = guardian_scene_log_detail_on_event,
};

static void (*const guardian_scene_on_exit_handlers[GuardianSceneCount])(void*) = {
    [GuardianSceneMainMenu]      = guardian_scene_main_menu_on_exit,
    [GuardianSceneDashboard]     = guardian_scene_dashboard_on_exit,
    [GuardianSceneAlertConfig]   = guardian_scene_alert_config_on_exit,
    [GuardianSceneHoneypotConfig]= guardian_scene_honeypot_config_on_exit,
    [GuardianSceneWhitelist]     = guardian_scene_whitelist_on_exit,
    [GuardianSceneLogViewer]     = guardian_scene_log_viewer_on_exit,
    [GuardianSceneLogDetail]     = guardian_scene_log_detail_on_exit,
};

static const SceneManagerHandlers guardian_scene_manager_handlers = {
    .on_enter_handlers = guardian_scene_on_enter_handlers,
    .on_event_handlers = guardian_scene_on_event_handlers,
    .on_exit_handlers  = guardian_scene_on_exit_handlers,
    .scene_num         = GuardianSceneCount,
};

// ── Event callbacks ───────────────────────────────────────────────────────────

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
    memset(app, 0, sizeof(GuardianApp));

    // Open system services
    app->gui           = furi_record_open(RECORD_GUI);
    app->notifications = furi_record_open(RECORD_NOTIFICATION);
    app->storage       = furi_record_open(RECORD_STORAGE);

    // Create ViewDispatcher
    app->view_dispatcher = view_dispatcher_alloc();
    view_dispatcher_set_event_callback_context(app->view_dispatcher, app);
    view_dispatcher_set_custom_event_callback(app->view_dispatcher, guardian_custom_event_callback);
    view_dispatcher_set_navigation_event_callback(app->view_dispatcher, guardian_back_event_callback);

    // Create SceneManager
    app->scene_manager = scene_manager_alloc(&guardian_scene_manager_handlers, app);

    // Create view modules
    app->submenu = submenu_alloc();
    view_dispatcher_add_view(
        app->view_dispatcher, GuardianViewSubmenu, submenu_get_view(app->submenu));

    app->variable_item_list = variable_item_list_alloc();
    view_dispatcher_add_view(
        app->view_dispatcher,
        GuardianViewVariableItemList,
        variable_item_list_get_view(app->variable_item_list));

    app->text_input = text_input_alloc();
    view_dispatcher_add_view(
        app->view_dispatcher, GuardianViewTextInput, text_input_get_view(app->text_input));

    app->byte_input = byte_input_alloc();
    view_dispatcher_add_view(
        app->view_dispatcher, GuardianViewByteInput, byte_input_get_view(app->byte_input));

    app->text_box = text_box_alloc();
    view_dispatcher_add_view(
        app->view_dispatcher, GuardianViewTextBox, text_box_get_view(app->text_box));

    // Attach dispatcher to GUI
    view_dispatcher_attach_to_gui(app->view_dispatcher, app->gui, ViewDispatcherTypeFullscreen);

    // Allocate application modules
    app->uart_manager  = uart_manager_alloc();
    app->alert_engine  = alert_engine_alloc(app->notifications);
    app->event_logger  = event_logger_alloc(app->storage);
    app->mac_tracker   = mac_tracker_alloc();

    // Allocate whitelist struct and load from storage
    app->whitelist = malloc(sizeof(Whitelist));
    memset(app->whitelist, 0, sizeof(Whitelist));
    whitelist_manager_load(app->storage, app->whitelist);

    // Load config (falls back to defaults on failure)
    if(!config_manager_load(app->storage, &app->config)) {
        config_manager_set_defaults(&app->config);
    }

    return app;
}

static void guardian_app_free(GuardianApp* app) {
    // Free modules
    uart_manager_free(app->uart_manager);
    alert_engine_free(app->alert_engine);
    event_logger_free(app->event_logger);
    mac_tracker_free(app->mac_tracker);
    free(app->whitelist);

    // Remove views before freeing
    view_dispatcher_remove_view(app->view_dispatcher, GuardianViewSubmenu);
    submenu_free(app->submenu);

    view_dispatcher_remove_view(app->view_dispatcher, GuardianViewVariableItemList);
    variable_item_list_free(app->variable_item_list);

    view_dispatcher_remove_view(app->view_dispatcher, GuardianViewTextInput);
    text_input_free(app->text_input);

    view_dispatcher_remove_view(app->view_dispatcher, GuardianViewByteInput);
    byte_input_free(app->byte_input);

    view_dispatcher_remove_view(app->view_dispatcher, GuardianViewTextBox);
    text_box_free(app->text_box);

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
