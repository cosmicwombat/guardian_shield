#include "guardian_shield.h"
#include "config/config_manager.h"

static const char* const threshold_names[] = {"OFF", "LOW", "MEDIUM", "HIGH", "CRITICAL"};

// Map threshold index to AlertChannelConfig values
// index 0 = OFF (enabled=false), 1-4 = LOW/MED/HIGH/CRIT (enabled=true, threshold=0-3)

static void update_channel(AlertChannelConfig* ch, uint8_t index) {
    if(index == 0) {
        ch->enabled = false;
    } else {
        ch->enabled = true;
        ch->threshold = (GuardianSeverity)(index - 1);
    }
}

static uint8_t channel_to_index(const AlertChannelConfig* ch) {
    if(!ch->enabled) return 0;
    return (uint8_t)(ch->threshold + 1);
}

static void alert_config_changed(VariableItem* item) {
    GuardianApp* app = variable_item_get_context(item);
    uint8_t index = variable_item_get_current_value_index(item);
    variable_item_set_current_value_text(item, threshold_names[index]);

    // Determine which channel this is by the item index
    uint8_t item_idx = variable_item_list_get_selected_item_index(app->variable_item_list);
    switch(item_idx) {
    case 0: update_channel(&app->config.alerts.screen, index); break;
    case 1: update_channel(&app->config.alerts.led, index); break;
    case 2: update_channel(&app->config.alerts.vibration, index); break;
    case 3: update_channel(&app->config.alerts.speaker, index); break;
    }
    config_manager_save(app->storage, &app->config);
}

void guardian_scene_alert_config_on_enter(void* context) {
    GuardianApp* app = context;
    VariableItemList* list = app->variable_item_list;
    variable_item_list_reset(list);

    VariableItem* item;
    uint8_t idx;

    item = variable_item_list_add(list, "Screen", 5, alert_config_changed, app);
    idx = channel_to_index(&app->config.alerts.screen);
    variable_item_set_current_value_index(item, idx);
    variable_item_set_current_value_text(item, threshold_names[idx]);

    item = variable_item_list_add(list, "LED", 5, alert_config_changed, app);
    idx = channel_to_index(&app->config.alerts.led);
    variable_item_set_current_value_index(item, idx);
    variable_item_set_current_value_text(item, threshold_names[idx]);

    item = variable_item_list_add(list, "Vibration", 5, alert_config_changed, app);
    idx = channel_to_index(&app->config.alerts.vibration);
    variable_item_set_current_value_index(item, idx);
    variable_item_set_current_value_text(item, threshold_names[idx]);

    item = variable_item_list_add(list, "Speaker", 5, alert_config_changed, app);
    idx = channel_to_index(&app->config.alerts.speaker);
    variable_item_set_current_value_index(item, idx);
    variable_item_set_current_value_text(item, threshold_names[idx]);

    view_dispatcher_switch_to_view(app->view_dispatcher, GuardianViewVariableItemList);
}

bool guardian_scene_alert_config_on_event(void* context, SceneManagerEvent event) {
    UNUSED(context);
    UNUSED(event);
    return false;
}

void guardian_scene_alert_config_on_exit(void* context) {
    GuardianApp* app = context;
    variable_item_list_reset(app->variable_item_list);
}
