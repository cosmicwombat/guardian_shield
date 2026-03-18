#include "guardian_shield.h"
#include "config/config_manager.h"

static const char* const bool_names[] = {"OFF", "ON"};

typedef enum {
    HoneypotItemSsid,
    HoneypotItemBroadcast,
    HoneypotItemProbes,
    HoneypotItemDeauths,
    HoneypotItemBeacons,
    HoneypotItemPwnagotchi,
} HoneypotItem;

static void honeypot_toggle_changed(VariableItem* item) {
    GuardianApp* app = variable_item_get_context(item);
    uint8_t idx = variable_item_get_current_value_index(item);
    variable_item_set_current_value_text(item, bool_names[idx]);

    uint8_t item_idx = variable_item_list_get_selected_item_index(app->variable_item_list);
    bool val = (idx == 1);
    switch(item_idx) {
    case HoneypotItemBroadcast: app->config.honeypot.broadcast = val; break;
    case HoneypotItemProbes: app->config.honeypot.sniff_probes = val; break;
    case HoneypotItemDeauths: app->config.honeypot.sniff_deauths = val; break;
    case HoneypotItemBeacons: app->config.honeypot.sniff_beacons = val; break;
    case HoneypotItemPwnagotchi: app->config.honeypot.detect_pwnagotchi = val; break;
    default: break;
    }
    config_manager_save(app->storage, &app->config);
}

static void ssid_text_input_callback(void* context) {
    GuardianApp* app = context;
    strncpy(app->config.honeypot.ssid, app->text_input_buf, sizeof(app->config.honeypot.ssid) - 1);
    config_manager_save(app->storage, &app->config);
    scene_manager_previous_scene(app->scene_manager);
}

static void honeypot_item_clicked(void* context, uint32_t index) {
    GuardianApp* app = context;
    if(index == HoneypotItemSsid) {
        strncpy(app->text_input_buf, app->config.honeypot.ssid, sizeof(app->text_input_buf) - 1);
        text_input_reset(app->text_input);
        text_input_set_header_text(app->text_input, "Honeypot SSID:");
        text_input_set_result_callback(
            app->text_input, ssid_text_input_callback, app,
            app->text_input_buf, sizeof(app->text_input_buf), true);
        view_dispatcher_switch_to_view(app->view_dispatcher, GuardianViewTextInput);
    }
}

void guardian_scene_honeypot_config_on_enter(void* context) {
    GuardianApp* app = context;
    VariableItemList* list = app->variable_item_list;
    variable_item_list_reset(list);
    variable_item_list_set_enter_callback(list, honeypot_item_clicked, app);

    VariableItem* item;

    // SSID (no value cycling — opens text input on click)
    item = variable_item_list_add(list, "SSID", 1, NULL, app);
    variable_item_set_current_value_text(item, app->config.honeypot.ssid);

    item = variable_item_list_add(list, "Broadcast", 2, honeypot_toggle_changed, app);
    variable_item_set_current_value_index(item, app->config.honeypot.broadcast ? 1 : 0);
    variable_item_set_current_value_text(item, bool_names[app->config.honeypot.broadcast ? 1 : 0]);

    item = variable_item_list_add(list, "Sniff Probes", 2, honeypot_toggle_changed, app);
    variable_item_set_current_value_index(item, app->config.honeypot.sniff_probes ? 1 : 0);
    variable_item_set_current_value_text(item, bool_names[app->config.honeypot.sniff_probes ? 1 : 0]);

    item = variable_item_list_add(list, "Sniff Deauths", 2, honeypot_toggle_changed, app);
    variable_item_set_current_value_index(item, app->config.honeypot.sniff_deauths ? 1 : 0);
    variable_item_set_current_value_text(item, bool_names[app->config.honeypot.sniff_deauths ? 1 : 0]);

    item = variable_item_list_add(list, "Sniff Beacons", 2, honeypot_toggle_changed, app);
    variable_item_set_current_value_index(item, app->config.honeypot.sniff_beacons ? 1 : 0);
    variable_item_set_current_value_text(item, bool_names[app->config.honeypot.sniff_beacons ? 1 : 0]);

    item = variable_item_list_add(list, "Pwnagotchi", 2, honeypot_toggle_changed, app);
    variable_item_set_current_value_index(item, app->config.honeypot.detect_pwnagotchi ? 1 : 0);
    variable_item_set_current_value_text(item, bool_names[app->config.honeypot.detect_pwnagotchi ? 1 : 0]);

    view_dispatcher_switch_to_view(app->view_dispatcher, GuardianViewVariableItemList);
}

bool guardian_scene_honeypot_config_on_event(void* context, SceneManagerEvent event) {
    UNUSED(context);
    UNUSED(event);
    return false;
}

void guardian_scene_honeypot_config_on_exit(void* context) {
    GuardianApp* app = context;
    variable_item_list_reset(app->variable_item_list);
}
