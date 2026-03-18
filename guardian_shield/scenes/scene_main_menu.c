#include "guardian_shield.h"

typedef enum {
    MainMenuIndexMonitor,
    MainMenuIndexAlertConfig,
    MainMenuIndexHoneypotConfig,
    MainMenuIndexWhitelist,
    MainMenuIndexViewLogs,
} MainMenuIndex;

static void main_menu_callback(void* context, uint32_t index) {
    GuardianApp* app = context;
    switch(index) {
    case MainMenuIndexMonitor:
        scene_manager_next_scene(app->scene_manager, GuardianSceneDashboard);
        break;
    case MainMenuIndexAlertConfig:
        scene_manager_next_scene(app->scene_manager, GuardianSceneAlertConfig);
        break;
    case MainMenuIndexHoneypotConfig:
        scene_manager_next_scene(app->scene_manager, GuardianSceneHoneypotConfig);
        break;
    case MainMenuIndexWhitelist:
        scene_manager_next_scene(app->scene_manager, GuardianSceneWhitelist);
        break;
    case MainMenuIndexViewLogs:
        scene_manager_next_scene(app->scene_manager, GuardianSceneLogViewer);
        break;
    }
}

void guardian_scene_main_menu_on_enter(void* context) {
    GuardianApp* app = context;
    submenu_reset(app->submenu);
    submenu_set_header(app->submenu, "Guardian Shield");
    submenu_add_item(app->submenu, "Start Monitoring", MainMenuIndexMonitor, main_menu_callback, app);
    submenu_add_item(app->submenu, "Alert Settings", MainMenuIndexAlertConfig, main_menu_callback, app);
    submenu_add_item(app->submenu, "Honeypot Config", MainMenuIndexHoneypotConfig, main_menu_callback, app);
    submenu_add_item(app->submenu, "Whitelist", MainMenuIndexWhitelist, main_menu_callback, app);
    submenu_add_item(app->submenu, "View Logs", MainMenuIndexViewLogs, main_menu_callback, app);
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
