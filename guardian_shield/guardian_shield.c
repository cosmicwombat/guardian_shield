#include "guardian_shield.h"
#include "uart/uart_manager.h"
#include "subghz/subghz_monitor.h"
#include "ble/ble_scanner.h"
#include "engine/alert_engine.h"
#include "engine/baseline.h"
#include "engine/mac_tracker.h"
#include "logging/event_logger.h"
#include "config/config_manager.h"
#include "cli/cli_bridge.h"
#include <expansion/expansion.h>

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

    // Disable expansion service early — it holds USART which we need for ESP32
    Expansion* expansion = furi_record_open(RECORD_EXPANSION);
    expansion_disable(expansion);
    furi_record_close(RECORD_EXPANSION);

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

    // Allocate dashboard custom view (lives for entire app, like submenu)
    // Model is allocated in scene_dashboard on_enter (it knows the model type)
    app->dashboard_view = view_alloc();
    view_dispatcher_add_view(app->view_dispatcher, GuardianViewDashboard, app->dashboard_view);

    // Attach dispatcher to GUI
    view_dispatcher_attach_to_gui(app->view_dispatcher, app->gui, ViewDispatcherTypeFullscreen);

    // Allocate application modules
    app->uart_manager   = uart_manager_alloc();
    app->subghz_monitor = subghz_monitor_alloc();
    app->ble_scanner    = ble_scanner_alloc();
    app->alert_engine  = alert_engine_alloc(app->notifications);
    app->event_logger  = event_logger_alloc(app->storage);
    app->mac_tracker   = mac_tracker_alloc();
    app->baseline      = baseline_alloc();

    // Allocate whitelist struct and load from storage
    app->whitelist = malloc(sizeof(Whitelist));
    memset(app->whitelist, 0, sizeof(Whitelist));
    whitelist_manager_load(app->storage, app->whitelist);

    // CLI bridge — register USB serial commands for log export
    app->cli_bridge = cli_bridge_alloc(app->storage);
    cli_bridge_register(app->cli_bridge);

    // Event queue — worker pushes, main thread drains (lives for entire app)
    app->event_queue = furi_message_queue_alloc(16, sizeof(GuardianEvent));

    // Load config (falls back to defaults on failure)
    if(!config_manager_load(app->storage, &app->config)) {
        config_manager_set_defaults(&app->config);
    }

    return app;
}

static void guardian_app_free(GuardianApp* app) {
    // Unregister CLI commands (blocks until any in-flight command finishes)
    cli_bridge_unregister(app->cli_bridge);
    cli_bridge_free(app->cli_bridge);

    // Free event queue
    furi_message_queue_free(app->event_queue);

    // Free modules
    uart_manager_free(app->uart_manager);
    subghz_monitor_free(app->subghz_monitor);
    ble_scanner_free(app->ble_scanner);
    alert_engine_free(app->alert_engine);
    event_logger_free(app->event_logger);
    mac_tracker_free(app->mac_tracker);
    baseline_free(app->baseline);
    free(app->whitelist);

    // Remove views before freeing
    view_dispatcher_remove_view(app->view_dispatcher, GuardianViewDashboard);
    view_free(app->dashboard_view);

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

    // Re-enable expansion service
    Expansion* expansion = furi_record_open(RECORD_EXPANSION);
    expansion_enable(expansion);
    furi_record_close(RECORD_EXPANSION);

    free(app);
}

// ── Entry point ───────────────────────────────────────────────────────────────

int32_t guardian_shield_app(void* p) {
    UNUSED(p);

    GuardianApp* app = guardian_app_alloc();

    // Start radios once for the entire app lifetime
    uart_manager_start(app->uart_manager);
    subghz_monitor_start(app->subghz_monitor);
    ble_scanner_start(app->ble_scanner);

    scene_manager_next_scene(app->scene_manager, GuardianSceneMainMenu);
    view_dispatcher_run(app->view_dispatcher);

    // Stop radios after event loop exits
    ble_scanner_stop(app->ble_scanner);
    subghz_monitor_stop(app->subghz_monitor);
    uart_manager_stop(app->uart_manager);

    guardian_app_free(app);

    return 0;
}
