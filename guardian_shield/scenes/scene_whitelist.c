#include "guardian_shield.h"
#include "config/config_manager.h"

#define WHITELIST_ADD_INDEX 0

// Forward declaration
static void whitelist_menu_callback(void* context, uint32_t index);

static void whitelist_refresh(GuardianApp* app) {
    submenu_reset(app->submenu);
    submenu_set_header(app->submenu, "Whitelist");
    submenu_add_item(app->submenu, "Add MAC...", WHITELIST_ADD_INDEX, whitelist_menu_callback, app);

    for(int i = 0; i < app->whitelist->count; i++) {
        // Format: "AA:BB:CC:DD:EE:FF label"
        char label[48];
        const WhitelistEntry* e = &app->whitelist->entries[i];
        snprintf(
            label,
            sizeof(label),
            "%02X:%02X:%02X:%02X:%02X:%02X %s",
            e->mac[0],
            e->mac[1],
            e->mac[2],
            e->mac[3],
            e->mac[4],
            e->mac[5],
            e->label);
        submenu_add_item(app->submenu, label, i + 1, whitelist_menu_callback, app);
    }
}

static void whitelist_label_callback(void* context) {
    GuardianApp* app = context;
    whitelist_manager_add(app->whitelist, app->byte_input_buf, app->text_input_buf);
    whitelist_manager_save(app->storage, app->whitelist);
    scene_manager_previous_scene(app->scene_manager); // Back to whitelist submenu
}

static void whitelist_mac_callback(void* context) {
    GuardianApp* app = context;
    // MAC entered, now get label
    memset(app->text_input_buf, 0, sizeof(app->text_input_buf));
    text_input_reset(app->text_input);
    text_input_set_header_text(app->text_input, "Label:");
    text_input_set_result_callback(
        app->text_input,
        whitelist_label_callback,
        app,
        app->text_input_buf,
        sizeof(app->text_input_buf),
        true);
    view_dispatcher_switch_to_view(app->view_dispatcher, GuardianViewTextInput);
}

static void whitelist_menu_callback(void* context, uint32_t index) {
    GuardianApp* app = context;
    if(index == WHITELIST_ADD_INDEX) {
        // Open ByteInput for MAC
        memset(app->byte_input_buf, 0, sizeof(app->byte_input_buf));
        byte_input_set_header_text(app->byte_input, "Enter MAC:");
        byte_input_set_result_callback(
            app->byte_input, whitelist_mac_callback, NULL, app, app->byte_input_buf, 6);
        view_dispatcher_switch_to_view(app->view_dispatcher, GuardianViewByteInput);
    } else {
        // Remove entry
        uint8_t entry_idx = (uint8_t)(index - 1);
        whitelist_manager_remove(app->whitelist, entry_idx);
        whitelist_manager_save(app->storage, app->whitelist);
        whitelist_refresh(app);
    }
}

void guardian_scene_whitelist_on_enter(void* context) {
    GuardianApp* app = context;
    whitelist_refresh(app);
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
