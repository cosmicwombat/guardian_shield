#pragma once

#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <gui/view_dispatcher.h>
#include <gui/scene_manager.h>
#include <gui/modules/submenu.h>
#include <gui/modules/variable_item_list.h>
#include <gui/modules/text_input.h>
#include <gui/modules/byte_input.h>
#include <gui/modules/text_box.h>
#include <notification/notification_messages.h>
#include <storage/storage.h>
#include <stdint.h>
#include <stdbool.h>

// ── Event types ──────────────────────────────────────────────────────────────

typedef enum {
    // WiFi (ESP32 Marauder)
    GuardianEventTypeBeacon = 0,
    GuardianEventTypeProbeBroadcast,
    GuardianEventTypeProbeDirected,
    GuardianEventTypeProbeScan,
    GuardianEventTypeDeauth,
    GuardianEventTypePwnagotchi,
    GuardianEventTypeEvilTwin,
    // Sub-GHz (CC1101)
    GuardianEventTypeRfSignal,
    GuardianEventTypeRfJamming,
    // BLE (STM32WB — custom firmware required)
    GuardianEventTypeBleDevice,
    GuardianEventTypeBleAirTag,
    GuardianEventTypeBleSpam,
    // System
    GuardianEventTypeConnectionLost,
    GuardianEventTypeSessionSummary,
    GuardianEventTypeCount,
} GuardianEventType;

// ── Severity ─────────────────────────────────────────────────────────────────

typedef enum {
    GuardianSeverityNone = -1,
    GuardianSeverityLow = 0,
    GuardianSeverityMedium,
    GuardianSeverityHigh,
    GuardianSeverityCritical,
    GuardianSeverityCount,
} GuardianSeverity;

// ── Event ────────────────────────────────────────────────────────────────────

typedef struct {
    uint32_t id;
    GuardianEventType type;
    GuardianSeverity severity;
    uint16_t score;
    uint8_t src_mac[6];
    int8_t rssi;
    uint32_t timestamp;
    char ssid[33];
    uint8_t channel;
    uint8_t dst_mac[6];
    uint32_t frequency;    // Sub-GHz frequency in Hz (e.g., 433920000)
    char ble_name[16];     // BLE device short name
    uint16_t manufacturer_id;  // BLE company ID (0xFFFF = unknown)
    int8_t tx_power_adv;       // BLE advertised TX power (0x7F = unknown)
    bool is_tracker;           // AirTag/SmartTag detected
    char raw[128];
} GuardianEvent;

// ── Alert channel config ──────────────────────────────────────────────────────

typedef struct {
    bool enabled;
    GuardianSeverity threshold;
} AlertChannelConfig;

typedef struct {
    AlertChannelConfig screen;
    AlertChannelConfig led;
    AlertChannelConfig vibration;
    AlertChannelConfig speaker;
} AlertConfig;

// ── Honeypot config ───────────────────────────────────────────────────────────

typedef struct {
    char ssid[33];
    bool broadcast;
    bool sniff_probes;
    bool sniff_deauths;
    bool sniff_beacons;
    bool detect_pwnagotchi;
} HoneypotConfig;

// ── App config ────────────────────────────────────────────────────────────────

typedef struct {
    HoneypotConfig honeypot;
    AlertConfig alerts;
} GuardianConfig;

// ── Scenes ────────────────────────────────────────────────────────────────────

typedef enum {
    GuardianSceneMainMenu = 0,
    GuardianSceneDashboard,
    GuardianSceneAlertConfig,
    GuardianSceneHoneypotConfig,
    GuardianSceneWhitelist,
    GuardianSceneLogViewer,
    GuardianSceneLogDetail,
    GuardianSceneCount,
} GuardianScene;

// ── Views ─────────────────────────────────────────────────────────────────────

typedef enum {
    GuardianViewSubmenu = 0,
    GuardianViewDashboard,
    GuardianViewVariableItemList,
    GuardianViewTextInput,
    GuardianViewByteInput,
    GuardianViewTextBox,
} GuardianView;

// Forward declarations for module types
typedef struct UartManager UartManager;
typedef struct AlertEngine AlertEngine;
typedef struct EventLogger EventLogger;
typedef struct MacTracker MacTracker;
typedef struct SubGhzMonitor SubGhzMonitor;
typedef struct BleScanner BleScanner;
typedef struct Baseline Baseline;
typedef struct CliBridge CliBridge;

// Forward declaration — full definition in config/config_manager.h
struct Whitelist;

// ── App struct ────────────────────────────────────────────────────────────────

typedef struct {
    Gui* gui;
    ViewDispatcher* view_dispatcher;
    SceneManager* scene_manager;

    // Views
    Submenu* submenu;
    VariableItemList* variable_item_list;
    TextInput* text_input;
    ByteInput* byte_input;
    TextBox* text_box;
    View* dashboard_view;

    // Config
    GuardianConfig config;

    // Services
    NotificationApp* notifications;
    Storage* storage;

    // Modules
    UartManager* uart_manager;
    SubGhzMonitor* subghz_monitor;
    BleScanner* ble_scanner;
    AlertEngine* alert_engine;
    EventLogger* event_logger;
    MacTracker* mac_tracker;
    struct Whitelist* whitelist;
    Baseline* baseline;
    CliBridge* cli_bridge;

    // Event queue — worker pushes parsed events, main thread drains on refresh
    FuriMessageQueue* event_queue;

    // Runtime state
    bool monitoring_active;
    uint32_t session_start_tick;
    uint32_t event_count;
    uint32_t unique_mac_count;

    // Text input buffers
    char text_input_buf[64];
    uint8_t byte_input_buf[6];
} GuardianApp;

// ── Scene handler declarations ────────────────────────────────────────────────

// Scene handlers — Main Menu
void guardian_scene_main_menu_on_enter(void* context);
bool guardian_scene_main_menu_on_event(void* context, SceneManagerEvent event);
void guardian_scene_main_menu_on_exit(void* context);

// Scene handlers — Dashboard
void guardian_scene_dashboard_on_enter(void* context);
bool guardian_scene_dashboard_on_event(void* context, SceneManagerEvent event);
void guardian_scene_dashboard_on_exit(void* context);

// Scene handlers — Alert Config
void guardian_scene_alert_config_on_enter(void* context);
bool guardian_scene_alert_config_on_event(void* context, SceneManagerEvent event);
void guardian_scene_alert_config_on_exit(void* context);

// Scene handlers — Honeypot Config
void guardian_scene_honeypot_config_on_enter(void* context);
bool guardian_scene_honeypot_config_on_event(void* context, SceneManagerEvent event);
void guardian_scene_honeypot_config_on_exit(void* context);

// Scene handlers — Whitelist
void guardian_scene_whitelist_on_enter(void* context);
bool guardian_scene_whitelist_on_event(void* context, SceneManagerEvent event);
void guardian_scene_whitelist_on_exit(void* context);

// Scene handlers — Log Viewer
void guardian_scene_log_viewer_on_enter(void* context);
bool guardian_scene_log_viewer_on_event(void* context, SceneManagerEvent event);
void guardian_scene_log_viewer_on_exit(void* context);

// Scene handlers — Log Detail
void guardian_scene_log_detail_on_enter(void* context);
bool guardian_scene_log_detail_on_event(void* context, SceneManagerEvent event);
void guardian_scene_log_detail_on_exit(void* context);
