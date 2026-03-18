# Guardian Shield v1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a Flipper Zero FAP that uses an ESP32 Marauder WiFi board to detect wireless scanning/attacks and alert the user in real-time.

**Architecture:** Marauder-driven — the FAP sends CLI commands to stock Marauder firmware over UART, parses text output into typed events, scores threats, fires configurable alerts (screen/LED/vibro/speaker), and logs NDJSON to SD card. Time-multiplexed sniff cycling handles Marauder's single-command limitation.

**Tech Stack:** C (Flipper Zero FuriHAL APIs), ufbt build system, ESP32 Marauder firmware v0.13.x+

**Spec:** `docs/superpowers/specs/2026-03-17-guardian-shield-v1-design.md`

---

## File Map

All files live under `guardian_shield/` in the project root.

| File | Responsibility |
|------|----------------|
| `application.fam` | App manifest |
| `guardian_shield.h` | Shared types: `GuardianEvent`, `GuardianEventType`, `GuardianSeverity`, config structs, scene/view enums, app struct |
| `guardian_shield.c` | Entry point, app alloc/free, ViewDispatcher setup, event pipeline wiring |
| `icons/shield_10px.png` | 10x10 1-bit app icon |
| `uart/uart_manager.h` | UART manager public API |
| `uart/uart_manager.c` | Serial init, TX, RX worker thread, command queue, cycle timer, health monitor |
| `uart/marauder_parser.h` | Parser public API |
| `uart/marauder_parser.c` | Line-by-line parser: text prefix matching → `GuardianEvent` structs |
| `engine/threat_scorer.h` | Scorer public API |
| `engine/threat_scorer.c` | Base severity + RSSI/repeat/cross-type/whitelist modifiers |
| `engine/alert_engine.h` | Alert engine public API |
| `engine/alert_engine.c` | Notification dispatch: LED, vibro, speaker per severity threshold |
| `engine/mac_tracker.h` | MAC tracker public API |
| `engine/mac_tracker.c` | Per-MAC state: event counts, timestamps, SSID sets, PROBE_SCAN detection |
| `logging/event_logger.h` | Logger public API |
| `logging/event_logger.c` | NDJSON writer, session file management |
| `config/config_manager.h` | Config public API |
| `config/config_manager.c` | Load/save `config.json` and `whitelist.json` to SD |
| `scenes/scene_main_menu.c` | Main menu scene (Submenu) |
| `scenes/scene_dashboard.c` | Live monitoring scene (custom View with event feed) |
| `scenes/scene_alert_config.c` | Alert settings scene (VariableItemList) |
| `scenes/scene_honeypot_config.c` | Honeypot config scene (VariableItemList + TextInput) |
| `scenes/scene_whitelist.c` | Whitelist management scene (Submenu + ByteInput + TextInput) |
| `scenes/scene_log_viewer.c` | Log viewer scene (Submenu → TextBox) |
| `tests/test_parser.c` | Host-side test for Marauder parser (compiles with gcc, no Flipper deps) |
| `tests/test_scorer.c` | Host-side test for threat scorer logic |
| `tests/test_mac_tracker.c` | Host-side test for MAC tracker and PROBE_SCAN detection |
| `tests/Makefile` | Build host-side tests with gcc |

**Testing approach:** Pure logic modules (parser, scorer, mac_tracker) get host-side C tests compiled with gcc — no Flipper hardware needed. These test files include the `.c` source directly and stub out Furi types. Hardware-dependent modules (UART, alerts, storage) are verified by building with `ufbt` and testing on-device.

---

## Task 1: Project Scaffolding & Build System

**Files:**
- Create: `guardian_shield/application.fam`
- Create: `guardian_shield/guardian_shield.h`
- Create: `guardian_shield/guardian_shield.c`
- Create: `guardian_shield/icons/shield_10px.png`

- [ ] **Step 1: Install ufbt and update SDK**

```bash
pip install ufbt
ufbt update --channel=release
```

Expected: SDK downloads and prints version info for firmware 1.4.x.

- [ ] **Step 2: Create project directory structure**

```bash
mkdir -p guardian_shield/icons
mkdir -p guardian_shield/uart
mkdir -p guardian_shield/engine
mkdir -p guardian_shield/logging
mkdir -p guardian_shield/config
mkdir -p guardian_shield/scenes
mkdir -p guardian_shield/tests
```

- [ ] **Step 3: Create the app icon**

Create a 10x10 pixel monochrome PNG at `guardian_shield/icons/shield_10px.png`. Draw a simple shield shape — white pixels on transparent background, 1-bit depth.

Use ImageMagick or Python PIL to generate it:
```bash
python3 -c "
from PIL import Image, ImageDraw
img = Image.new('1', (10, 10), 0)
d = ImageDraw.Draw(img)
# Simple shield shape
d.polygon([(5,0),(9,2),(9,6),(5,9),(1,6),(1,2)], fill=1)
d.polygon([(5,1),(8,3),(8,6),(5,8),(2,6),(2,3)], fill=0)
d.polygon([(5,2),(7,3),(7,5),(5,7),(3,5),(3,3)], fill=1)
img.save('guardian_shield/icons/shield_10px.png')
"
```

- [ ] **Step 4: Write `application.fam`**

```python
# guardian_shield/application.fam
App(
    appid="guardian_shield",
    name="Guardian Shield",
    apptype=FlipperAppType.EXTERNAL,
    entry_point="guardian_shield_app",
    stack_size=8 * 1024,
    fap_category="GPIO",
    fap_icon="icons/shield_10px.png",
    fap_icon_assets="icons",
    fap_author="rkeller",
    fap_version=(1, 0),
    fap_description="WiFi early warning system - detects scanning and attacks via ESP32 Marauder",
    requires=["gui", "storage", "notification"],
    order=10,
)
```

- [ ] **Step 5: Write minimal `guardian_shield.h`**

```c
// guardian_shield/guardian_shield.h
#pragma once

#include <furi.h>
#include <gui/gui.h>
#include <gui/view_dispatcher.h>
#include <gui/scene_manager.h>
#include <gui/modules/submenu.h>
#include <notification/notification_messages.h>
#include <storage/storage.h>

// ─── Event Types ───

typedef enum {
    EventTypeBeacon,
    EventTypeProbeBroadcast,
    EventTypeProbeDirected,
    EventTypeProbeScan,
    EventTypeDeauth,
    EventTypePwnagotchi,
    EventTypeConnectionLost,
    EventTypeSessionSummary,
    EventTypeCount,
} GuardianEventType;

typedef enum {
    SeverityLow,
    SeverityMedium,
    SeverityHigh,
    SeverityCritical,
    SeverityCount,
    SeverityNone = -1,
} GuardianSeverity;

// ─── Core Event Struct ───

typedef struct {
    uint32_t id;
    GuardianEventType type;
    GuardianSeverity severity;
    uint8_t score;
    uint8_t src_mac[6];
    int8_t rssi;
    uint32_t timestamp;
    char ssid[33];
    uint8_t channel;
    uint8_t dst_mac[6];
    char raw[128];
} GuardianEvent;

// ─── Alert Config ───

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

// ─── Honeypot Config ───

typedef struct {
    char ssid[33];
    bool broadcast;
    bool sniff_probes;
    bool sniff_deauths;
    bool sniff_beacons;
    bool detect_pwnagotchi;
} HoneypotConfig;

// ─── App Config ───

typedef struct {
    HoneypotConfig honeypot;
    AlertConfig alerts;
} GuardianConfig;

// ─── Scene & View IDs ───

typedef enum {
    GuardianSceneMainMenu,
    GuardianSceneDashboard,
    GuardianSceneAlertConfig,
    GuardianSceneHoneypotConfig,
    GuardianSceneWhitelist,
    GuardianSceneLogViewer,
    GuardianSceneLogDetail,
    GuardianSceneCount,
} GuardianScene;

typedef enum {
    GuardianViewSubmenu,
    GuardianViewDashboard,
    GuardianViewVariableItemList,
    GuardianViewTextInput,
    GuardianViewByteInput,
    GuardianViewTextBox,
} GuardianViewId;

// ─── Forward declarations ───

typedef struct GuardianApp GuardianApp;

// ─── App Struct ───

struct GuardianApp {
    Gui* gui;
    ViewDispatcher* view_dispatcher;
    SceneManager* scene_manager;

    // Views
    Submenu* submenu;

    // Config
    GuardianConfig config;

    // Services
    NotificationApp* notifications;
    Storage* storage;
};

// ─── Scene handler declarations (generated pattern) ───

void guardian_scene_main_menu_on_enter(void* context);
bool guardian_scene_main_menu_on_event(void* context, SceneManagerEvent event);
void guardian_scene_main_menu_on_exit(void* context);
```

- [ ] **Step 6: Write minimal `guardian_shield.c`**

A bare-bones entry point that shows the main menu with a single "Coming Soon" item, proving the build system and app lifecycle work.

```c
// guardian_shield/guardian_shield.c
#include "guardian_shield.h"

// ─── Scene Handlers (temporary — just main menu) ───

static void main_menu_callback(void* context, uint32_t index) {
    UNUSED(context);
    UNUSED(index);
}

void guardian_scene_main_menu_on_enter(void* context) {
    GuardianApp* app = context;
    submenu_reset(app->submenu);
    submenu_set_header(app->submenu, "Guardian Shield");
    submenu_add_item(app->submenu, "Start Monitoring", 0, main_menu_callback, app);
    submenu_add_item(app->submenu, "Alert Settings", 1, main_menu_callback, app);
    submenu_add_item(app->submenu, "Honeypot Config", 2, main_menu_callback, app);
    submenu_add_item(app->submenu, "Whitelist", 3, main_menu_callback, app);
    submenu_add_item(app->submenu, "View Logs", 4, main_menu_callback, app);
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

// ─── Scene Manager Config ───

static const SceneManagerHandlers scene_handlers = {
    .on_enter_handlers =
        (const on_enter_handler[]){
            [GuardianSceneMainMenu] = guardian_scene_main_menu_on_enter,
        },
    .on_event_handlers =
        (const on_event_handler[]){
            [GuardianSceneMainMenu] = guardian_scene_main_menu_on_event,
        },
    .on_exit_handlers =
        (const on_exit_handler[]){
            [GuardianSceneMainMenu] = guardian_scene_main_menu_on_exit,
        },
    .scene_num = 1, // Only main menu for now
};

// ─── Navigation ───

static bool guardian_back_event_callback(void* context) {
    GuardianApp* app = context;
    return scene_manager_handle_back_event(app->scene_manager);
}

// ─── App Lifecycle ───

static GuardianApp* guardian_app_alloc(void) {
    GuardianApp* app = malloc(sizeof(GuardianApp));

    // Open services
    app->gui = furi_record_open(RECORD_GUI);
    app->notifications = furi_record_open(RECORD_NOTIFICATION);
    app->storage = furi_record_open(RECORD_STORAGE);

    // Scene manager
    app->scene_manager = scene_manager_alloc(&scene_handlers, app);

    // View dispatcher
    app->view_dispatcher = view_dispatcher_alloc();
    view_dispatcher_set_event_callback_context(app->view_dispatcher, app);
    view_dispatcher_set_navigation_event_callback(
        app->view_dispatcher, guardian_back_event_callback);
    view_dispatcher_attach_to_gui(app->view_dispatcher, app->gui, ViewDispatcherTypeFullscreen);

    // Submenu view
    app->submenu = submenu_alloc();
    view_dispatcher_add_view(
        app->view_dispatcher, GuardianViewSubmenu, submenu_get_view(app->submenu));

    return app;
}

static void guardian_app_free(GuardianApp* app) {
    // Remove and free views
    view_dispatcher_remove_view(app->view_dispatcher, GuardianViewSubmenu);
    submenu_free(app->submenu);

    // Free managers
    scene_manager_free(app->scene_manager);
    view_dispatcher_free(app->view_dispatcher);

    // Close services
    furi_record_close(RECORD_NOTIFICATION);
    furi_record_close(RECORD_GUI);
    furi_record_close(RECORD_STORAGE);

    free(app);
}

// ─── Entry Point ───

int32_t guardian_shield_app(void* p) {
    UNUSED(p);

    GuardianApp* app = guardian_app_alloc();

    scene_manager_next_scene(app->scene_manager, GuardianSceneMainMenu);
    view_dispatcher_run(app->view_dispatcher);

    guardian_app_free(app);
    return 0;
}
```

- [ ] **Step 7: Build with ufbt**

```bash
cd guardian_shield && ufbt
```

Expected: Compiles successfully, produces `dist/guardian_shield.fap`.

- [ ] **Step 8: Deploy and verify on Flipper**

```bash
ufbt launch
```

Expected: App appears in GPIO menu as "Guardian Shield". Opening it shows the main menu with 5 items. Back button exits cleanly.

- [ ] **Step 9: Commit**

```bash
git init
git add application.fam guardian_shield.h guardian_shield.c icons/
git commit -m "feat: project scaffold with build system and main menu"
```

---

## Task 2: Marauder Parser (Pure Logic + Host Tests)

**Files:**
- Create: `guardian_shield/uart/marauder_parser.h`
- Create: `guardian_shield/uart/marauder_parser.c`
- Create: `guardian_shield/tests/test_parser.c`
- Create: `guardian_shield/tests/Makefile`

This module is pure string parsing with no Flipper dependencies — it converts Marauder text output lines into `GuardianEvent` structs. We test it on the host machine with gcc.

- [ ] **Step 1: Create test stubs header**

Create `guardian_shield/tests/test_stubs.h` — minimal type stubs so parser code compiles on host without Flipper SDK:

```c
// guardian_shield/tests/test_stubs.h
#pragma once

// Stub out Flipper types for host-side testing
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

// Stub furi types used in guardian_shield.h
#define UNUSED(x) (void)(x)

// Override the Flipper includes with nothing
#define _FURI_H_
#define _GUI_GUI_H_
#define _VIEW_DISPATCHER_H_
#define _SCENE_MANAGER_H_
#define _SUBMENU_H_
#define _NOTIFICATION_MESSAGES_H_
#define _STORAGE_H_

// Stub types referenced in the app struct
typedef void Gui;
typedef void ViewDispatcher;
typedef void SceneManager;
typedef void Submenu;
typedef void NotificationApp;
typedef void Storage;
typedef void View;
typedef struct { int dummy; } SceneManagerEvent;

// Stub the scene handler types
typedef void (*on_enter_handler)(void*);
typedef bool (*on_event_handler)(void*, SceneManagerEvent);
typedef void (*on_exit_handler)(void*);
typedef struct {
    const on_enter_handler* on_enter_handlers;
    const on_event_handler* on_event_handlers;
    const on_exit_handler* on_exit_handlers;
    uint32_t scene_num;
} SceneManagerHandlers;
```

- [ ] **Step 2: Write failing parser tests**

```c
// guardian_shield/tests/test_parser.c
#include "test_stubs.h"
#include "../guardian_shield.h"
#include "../uart/marauder_parser.h"
#include "../uart/marauder_parser.c"  // Include source directly

static int tests_run = 0;
static int tests_passed = 0;

#define ASSERT(cond, msg) do { \
    tests_run++; \
    if(!(cond)) { \
        printf("FAIL: %s (line %d): %s\n", __func__, __LINE__, msg); \
    } else { \
        tests_passed++; \
    } \
} while(0)

static void test_parse_probe_request(void) {
    MarauderParser* parser = marauder_parser_alloc();
    GuardianEvent event;

    bool result = marauder_parser_feed_line(
        parser,
        "Probe: SSID: NETGEAR_5G_Guest SRC: A4:83:E7:11:22:33 RSSI: -42",
        &event);

    ASSERT(result == true, "should parse probe line");
    ASSERT(event.type == EventTypeProbeDirected || event.type == EventTypeProbeBroadcast,
           "should be a probe type");
    ASSERT(event.rssi == -42, "should extract RSSI");
    ASSERT(strcmp(event.ssid, "NETGEAR_5G_Guest") == 0, "should extract SSID");
    ASSERT(event.src_mac[0] == 0xA4, "should parse MAC byte 0");
    ASSERT(event.src_mac[1] == 0x83, "should parse MAC byte 1");
    ASSERT(event.src_mac[2] == 0xE7, "should parse MAC byte 2");

    marauder_parser_free(parser);
}

static void test_parse_probe_broadcast(void) {
    MarauderParser* parser = marauder_parser_alloc();
    GuardianEvent event;

    bool result = marauder_parser_feed_line(
        parser,
        "Probe: SSID:  SRC: D8:3A:DD:44:55:66 RSSI: -55",
        &event);

    ASSERT(result == true, "should parse broadcast probe");
    ASSERT(event.type == EventTypeProbeBroadcast, "empty SSID = broadcast");
    ASSERT(event.ssid[0] == '\0', "SSID should be empty");

    marauder_parser_free(parser);
}

static void test_parse_deauth(void) {
    MarauderParser* parser = marauder_parser_alloc();
    GuardianEvent event;

    bool result = marauder_parser_feed_line(
        parser,
        "Deauth: SRC: A4:83:E7:11:22:33 DST: FF:FF:FF:FF:FF:FF RSSI: -40 Ch: 6",
        &event);

    ASSERT(result == true, "should parse deauth line");
    ASSERT(event.type == EventTypeDeauth, "should be deauth type");
    ASSERT(event.rssi == -40, "should extract RSSI");
    ASSERT(event.channel == 6, "should extract channel");
    ASSERT(event.dst_mac[0] == 0xFF, "should parse dst MAC");

    marauder_parser_free(parser);
}

static void test_parse_beacon(void) {
    MarauderParser* parser = marauder_parser_alloc();
    GuardianEvent event;

    bool result = marauder_parser_feed_line(
        parser,
        "Beacon: SSID: CoffeeShop BSSID: DE:AD:BE:EF:00:01 Ch: 11 RSSI: -70",
        &event);

    ASSERT(result == true, "should parse beacon line");
    ASSERT(event.type == EventTypeBeacon, "should be beacon type");
    ASSERT(strcmp(event.ssid, "CoffeeShop") == 0, "should extract SSID");
    ASSERT(event.channel == 11, "should extract channel");

    marauder_parser_free(parser);
}

static void test_parse_pwnagotchi(void) {
    MarauderParser* parser = marauder_parser_alloc();
    GuardianEvent event;

    bool result = marauder_parser_feed_line(
        parser,
        "Pwnagotchi: pwn-01 RSSI: -35 Ch: 1",
        &event);

    ASSERT(result == true, "should parse pwnagotchi line");
    ASSERT(event.type == EventTypePwnagotchi, "should be pwnagotchi type");
    ASSERT(event.rssi == -35, "should extract RSSI");

    marauder_parser_free(parser);
}

static void test_ignore_non_event_lines(void) {
    MarauderParser* parser = marauder_parser_alloc();
    GuardianEvent event;

    ASSERT(!marauder_parser_feed_line(parser, "> sniffprobe", &event),
           "command echo should be ignored");
    ASSERT(!marauder_parser_feed_line(parser, "Sniffing...", &event),
           "status message should be ignored");
    ASSERT(!marauder_parser_feed_line(parser, "", &event),
           "empty line should be ignored");
    ASSERT(!marauder_parser_feed_line(parser, "Stopping...", &event),
           "stop message should be ignored");

    marauder_parser_free(parser);
}

static void test_raw_line_preserved(void) {
    MarauderParser* parser = marauder_parser_alloc();
    GuardianEvent event;
    const char* line = "Deauth: SRC: AA:BB:CC:DD:EE:FF DST: 11:22:33:44:55:66 RSSI: -50 Ch: 3";

    marauder_parser_feed_line(parser, line, &event);
    ASSERT(strcmp(event.raw, line) == 0, "raw field should contain original line");

    marauder_parser_free(parser);
}

int main(void) {
    printf("=== Marauder Parser Tests ===\n");
    test_parse_probe_request();
    test_parse_probe_broadcast();
    test_parse_deauth();
    test_parse_beacon();
    test_parse_pwnagotchi();
    test_ignore_non_event_lines();
    test_raw_line_preserved();
    printf("\n%d/%d tests passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
```

- [ ] **Step 3: Create tests Makefile**

```makefile
# guardian_shield/tests/Makefile
CC = gcc
CFLAGS = -Wall -Wextra -std=c11 -I..

all: test_parser test_scorer test_mac_tracker
	./test_parser
	./test_scorer
	./test_mac_tracker

test_parser: test_parser.c ../uart/marauder_parser.c
	$(CC) $(CFLAGS) -o $@ test_parser.c

test_scorer: test_scorer.c ../engine/threat_scorer.c
	$(CC) $(CFLAGS) -o $@ test_scorer.c

test_mac_tracker: test_mac_tracker.c ../engine/mac_tracker.c
	$(CC) $(CFLAGS) -o $@ test_mac_tracker.c

clean:
	rm -f test_parser test_scorer test_mac_tracker

.PHONY: all clean
```

- [ ] **Step 4: Run tests to verify they fail**

```bash
cd guardian_shield/tests && make test_parser
```

Expected: Compilation fails — `marauder_parser.h` and `.c` don't exist yet.

- [ ] **Step 5: Write `marauder_parser.h`**

```c
// guardian_shield/uart/marauder_parser.h
#pragma once

#include "../guardian_shield.h"

typedef struct MarauderParser MarauderParser;

MarauderParser* marauder_parser_alloc(void);
void marauder_parser_free(MarauderParser* parser);

// Feed a line of Marauder serial output.
// Returns true and fills `out` if the line was a recognized event.
// Returns false for non-event lines (command echoes, status messages, etc).
bool marauder_parser_feed_line(MarauderParser* parser, const char* line, GuardianEvent* out);

// Set the honeypot SSID so the parser can distinguish PROBE_DIRECTED from PROBE_BROADCAST.
void marauder_parser_set_honeypot_ssid(MarauderParser* parser, const char* ssid);
```

- [ ] **Step 6: Write `marauder_parser.c`**

```c
// guardian_shield/uart/marauder_parser.c
#include "marauder_parser.h"
#include <string.h>
#include <stdlib.h>

struct MarauderParser {
    char honeypot_ssid[33];
};

MarauderParser* marauder_parser_alloc(void) {
    MarauderParser* parser = malloc(sizeof(MarauderParser));
    memset(parser, 0, sizeof(MarauderParser));
    return parser;
}

void marauder_parser_free(MarauderParser* parser) {
    free(parser);
}

void marauder_parser_set_honeypot_ssid(MarauderParser* parser, const char* ssid) {
    strncpy(parser->honeypot_ssid, ssid, sizeof(parser->honeypot_ssid) - 1);
    parser->honeypot_ssid[sizeof(parser->honeypot_ssid) - 1] = '\0';
}

// ─── Helper: parse MAC address from "AA:BB:CC:DD:EE:FF" format ───

static bool parse_mac(const char* str, uint8_t mac[6]) {
    unsigned int m[6];
    if(sscanf(str, "%02X:%02X:%02X:%02X:%02X:%02X", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6) {
        return false;
    }
    for(int i = 0; i < 6; i++) mac[i] = (uint8_t)m[i];
    return true;
}

// ─── Helper: find value after "KEY: " in a line ───

static const char* find_field(const char* line, const char* key) {
    const char* pos = strstr(line, key);
    if(!pos) return NULL;
    pos += strlen(key);
    while(*pos == ' ') pos++;
    return pos;
}

// ─── Helper: extract integer after "KEY: " ───

static bool extract_int(const char* line, const char* key, int* out) {
    const char* val = find_field(line, key);
    if(!val) return false;
    *out = atoi(val);
    return true;
}

// ─── Helper: extract string field, stopping at known field markers ───

static const char* field_markers[] = {
    " SRC: ", " RSSI: ", " BSSID: ", " Ch: ", " DST: ", " SSID: ", NULL
};

static bool extract_string(const char* line, const char* key, char* out, size_t out_size) {
    const char* val = find_field(line, key);
    if(!val) return false;

    // Find the earliest known field marker after our value
    const char* end = val + strlen(val);
    for(const char** marker = field_markers; *marker; marker++) {
        const char* found = strstr(val, *marker);
        if(found && found < end) {
            end = found;
        }
    }

    size_t len = end - val;
    if(len >= out_size) len = out_size - 1;
    memcpy(out, val, len);
    out[len] = '\0';

    // Trim trailing spaces
    while(len > 0 && out[len - 1] == ' ') {
        out[--len] = '\0';
    }

    return len > 0;
}

// ─── Helper: extract MAC after "KEY: " ───

static bool extract_mac(const char* line, const char* key, uint8_t mac[6]) {
    const char* val = find_field(line, key);
    if(!val) return false;
    return parse_mac(val, mac);
}

// ─── Main parser ───

bool marauder_parser_feed_line(MarauderParser* parser, const char* line, GuardianEvent* out) {
    if(!line || !out) return false;
    if(strlen(line) == 0) return false;

    memset(out, 0, sizeof(GuardianEvent));

    // Preserve raw line
    strncpy(out->raw, line, sizeof(out->raw) - 1);
    out->raw[sizeof(out->raw) - 1] = '\0';

    // ─── Probe Request ───
    if(strncmp(line, "Probe:", 6) == 0) {
        int rssi = 0;
        extract_string(line, "SSID:", out->ssid, sizeof(out->ssid));
        extract_mac(line, "SRC:", out->src_mac);
        if(extract_int(line, "RSSI:", &rssi)) out->rssi = (int8_t)rssi;

        // Classify: directed vs broadcast
        if(out->ssid[0] == '\0') {
            out->type = EventTypeProbeBroadcast;
        } else if(parser->honeypot_ssid[0] &&
                  strcmp(out->ssid, parser->honeypot_ssid) == 0) {
            out->type = EventTypeProbeDirected;
        } else {
            // Probing a known SSID that isn't our honeypot — still a broadcast-level event
            out->type = EventTypeProbeBroadcast;
        }
        return true;
    }

    // ─── Deauth ───
    if(strncmp(line, "Deauth:", 7) == 0) {
        int rssi = 0;
        int ch = 0;
        out->type = EventTypeDeauth;
        extract_mac(line, "SRC:", out->src_mac);
        extract_mac(line, "DST:", out->dst_mac);
        if(extract_int(line, "RSSI:", &rssi)) out->rssi = (int8_t)rssi;
        if(extract_int(line, "Ch:", &ch)) out->channel = (uint8_t)ch;
        return true;
    }

    // ─── Beacon ───
    if(strncmp(line, "Beacon:", 7) == 0) {
        int rssi = 0;
        int ch = 0;
        out->type = EventTypeBeacon;
        extract_string(line, "SSID:", out->ssid, sizeof(out->ssid));
        extract_mac(line, "BSSID:", out->src_mac);
        if(extract_int(line, "RSSI:", &rssi)) out->rssi = (int8_t)rssi;
        if(extract_int(line, "Ch:", &ch)) out->channel = (uint8_t)ch;
        return true;
    }

    // ─── Pwnagotchi ───
    if(strncmp(line, "Pwnagotchi:", 11) == 0) {
        int rssi = 0;
        int ch = 0;
        out->type = EventTypePwnagotchi;
        // Name is between "Pwnagotchi: " and " RSSI:"
        const char* name_start = line + 12;
        const char* name_end = strstr(name_start, " RSSI:");
        if(name_end) {
            size_t len = name_end - name_start;
            if(len >= sizeof(out->ssid)) len = sizeof(out->ssid) - 1;
            strncpy(out->ssid, name_start, len);
            out->ssid[len] = '\0';
        }
        if(extract_int(line, "RSSI:", &rssi)) out->rssi = (int8_t)rssi;
        if(extract_int(line, "Ch:", &ch)) out->channel = (uint8_t)ch;
        return true;
    }

    // Not a recognized event line
    return false;
}
```

- [ ] **Step 7: Run parser tests**

```bash
cd guardian_shield/tests && make test_parser 2>&1 || gcc -Wall -Wextra -std=c11 -I.. -o test_parser test_parser.c && ./test_parser
```

Expected: All 7 test functions pass. Fix any failures before proceeding.

- [ ] **Step 8: Verify ufbt still builds**

```bash
cd guardian_shield && ufbt
```

Expected: Compiles. The parser files aren't referenced from the main app yet, but they should compile cleanly with the Flipper SDK too.

- [ ] **Step 9: Commit**

```bash
git add uart/ tests/
git commit -m "feat: marauder serial output parser with host-side tests"
```

---

## Task 3: MAC Tracker (Pure Logic + Host Tests)

**Files:**
- Create: `guardian_shield/engine/mac_tracker.h`
- Create: `guardian_shield/engine/mac_tracker.c`
- Create: `guardian_shield/tests/test_mac_tracker.c`

- [ ] **Step 1: Write failing MAC tracker tests**

```c
// guardian_shield/tests/test_mac_tracker.c
#include "test_stubs.h"
#include "../guardian_shield.h"
#include "../engine/mac_tracker.h"
#include "../engine/mac_tracker.c"

static int tests_run = 0;
static int tests_passed = 0;

#define ASSERT(cond, msg) do { \
    tests_run++; \
    if(!(cond)) { \
        printf("FAIL: %s (line %d): %s\n", __func__, __LINE__, msg); \
    } else { \
        tests_passed++; \
    } \
} while(0)

static GuardianEvent make_probe(const uint8_t mac[6], const char* ssid, uint32_t ts) {
    GuardianEvent e = {0};
    e.type = EventTypeProbeBroadcast;
    memcpy(e.src_mac, mac, 6);
    if(ssid) strncpy(e.ssid, ssid, 32);
    e.timestamp = ts;
    e.rssi = -50;
    return e;
}

static void test_event_count_tracking(void) {
    MacTracker* t = mac_tracker_alloc();
    uint8_t mac1[] = {0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03};
    GuardianEvent e = make_probe(mac1, "TestNet", 1000);

    mac_tracker_update(t, &e);
    MacTrackerEntry* entry = mac_tracker_get_entry(t, mac1);
    ASSERT(entry != NULL, "should create entry for new MAC");
    ASSERT(entry->total_count == 1, "count should be 1 after first event");

    mac_tracker_update(t, &e);
    ASSERT(entry->total_count == 2, "count should be 2 after second event");

    mac_tracker_free(t);
}

static void test_probe_scan_detection(void) {
    MacTracker* t = mac_tracker_alloc();
    uint8_t mac1[] = {0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03};
    uint32_t ts = 1000;

    // Send 5 probes with different SSIDs in 10 seconds — not enough for PROBE_SCAN
    for(int i = 0; i < 5; i++) {
        char ssid[16];
        snprintf(ssid, sizeof(ssid), "Network_%d", i);
        GuardianEvent e = make_probe(mac1, ssid, ts + i);
        mac_tracker_update(t, &e);
    }
    MacTrackerEntry* entry = mac_tracker_get_entry(t, mac1);
    ASSERT(!entry->is_scanner, "5 SSIDs should not trigger PROBE_SCAN");

    // Send 6th distinct SSID — should trigger
    GuardianEvent e6 = make_probe(mac1, "Network_5", ts + 5);
    mac_tracker_update(t, &e6);
    ASSERT(entry->is_scanner, "6 SSIDs in 10s should trigger PROBE_SCAN");

    mac_tracker_free(t);
}

static void test_probe_scan_window_expiry(void) {
    MacTracker* t = mac_tracker_alloc();
    uint8_t mac1[] = {0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03};

    // Send 3 probes at time 0
    for(int i = 0; i < 3; i++) {
        char ssid[16];
        snprintf(ssid, sizeof(ssid), "Net_%d", i);
        GuardianEvent e = make_probe(mac1, ssid, 0 + i);
        mac_tracker_update(t, &e);
    }

    // Send 3 more at time 20 (outside 10s window)
    for(int i = 3; i < 6; i++) {
        char ssid[16];
        snprintf(ssid, sizeof(ssid), "Net_%d", i);
        GuardianEvent e = make_probe(mac1, ssid, 20 + i);
        mac_tracker_update(t, &e);
    }

    MacTrackerEntry* entry = mac_tracker_get_entry(t, mac1);
    ASSERT(!entry->is_scanner, "SSIDs split across windows should not trigger");

    mac_tracker_free(t);
}

static void test_empty_ssid_excluded(void) {
    MacTracker* t = mac_tracker_alloc();
    uint8_t mac1[] = {0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03};

    // Send 10 broadcast probes (empty SSID) — should NOT trigger PROBE_SCAN
    for(int i = 0; i < 10; i++) {
        GuardianEvent e = make_probe(mac1, "", 1000 + i);
        mac_tracker_update(t, &e);
    }

    MacTrackerEntry* entry = mac_tracker_get_entry(t, mac1);
    ASSERT(!entry->is_scanner, "empty SSIDs should not count toward PROBE_SCAN");

    mac_tracker_free(t);
}

static void test_cross_type_detection(void) {
    MacTracker* t = mac_tracker_alloc();
    uint8_t mac1[] = {0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03};

    GuardianEvent e1 = make_probe(mac1, "Test", 1000);
    mac_tracker_update(t, &e1);

    GuardianEvent e2 = {0};
    e2.type = EventTypeDeauth;
    memcpy(e2.src_mac, mac1, 6);
    e2.timestamp = 1005;
    mac_tracker_update(t, &e2);

    MacTrackerEntry* entry = mac_tracker_get_entry(t, mac1);
    ASSERT(entry->type_flags > 1, "should have multiple type flags set");

    mac_tracker_free(t);
}

static void test_sticky_scanner_flag(void) {
    MacTracker* t = mac_tracker_alloc();
    uint8_t mac1[] = {0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03};

    // Trigger PROBE_SCAN
    for(int i = 0; i < 6; i++) {
        char ssid[16];
        snprintf(ssid, sizeof(ssid), "Net_%d", i);
        GuardianEvent e = make_probe(mac1, ssid, 1000 + i);
        mac_tracker_update(t, &e);
    }

    MacTrackerEntry* entry = mac_tracker_get_entry(t, mac1);
    ASSERT(entry->is_scanner, "should be marked as scanner");

    // Send another probe much later — should still be flagged
    GuardianEvent late = make_probe(mac1, "LateNet", 9999);
    mac_tracker_update(t, &late);
    ASSERT(entry->is_scanner, "scanner flag should be sticky");

    mac_tracker_free(t);
}

int main(void) {
    printf("=== MAC Tracker Tests ===\n");
    test_event_count_tracking();
    test_probe_scan_detection();
    test_probe_scan_window_expiry();
    test_empty_ssid_excluded();
    test_cross_type_detection();
    test_sticky_scanner_flag();
    printf("\n%d/%d tests passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
cd guardian_shield/tests && gcc -Wall -Wextra -std=c11 -I.. -o test_mac_tracker test_mac_tracker.c 2>&1
```

Expected: Fails — `mac_tracker.h` doesn't exist.

- [ ] **Step 3: Write `mac_tracker.h`**

```c
// guardian_shield/engine/mac_tracker.h
#pragma once

#include "../guardian_shield.h"

#define MAC_TRACKER_MAX_ENTRIES 64
#define MAC_TRACKER_MAX_TIMESTAMPS 16
#define MAC_TRACKER_MAX_SSIDS 8
#define MAC_TRACKER_SCAN_WINDOW_SEC 10
#define MAC_TRACKER_SCAN_SSID_THRESHOLD 6
#define MAC_TRACKER_REPEAT_WINDOW_SEC 300

typedef struct {
    uint8_t mac[6];
    bool active;
    uint32_t total_count;
    uint8_t type_flags;  // Bitmask of GuardianEventType values seen
    bool is_scanner;     // Sticky PROBE_SCAN flag

    // Circular buffer of recent event timestamps
    uint32_t timestamps[MAC_TRACKER_MAX_TIMESTAMPS];
    uint8_t ts_head;
    uint8_t ts_count;

    // Recent probed SSIDs with timestamps for PROBE_SCAN detection
    struct {
        char ssid[33];
        uint32_t timestamp;
    } recent_ssids[MAC_TRACKER_MAX_SSIDS];
    uint8_t ssid_count;
} MacTrackerEntry;

typedef struct MacTracker MacTracker;

MacTracker* mac_tracker_alloc(void);
void mac_tracker_free(MacTracker* tracker);

// Update tracker with a new event. May modify event->type to PROBE_SCAN.
void mac_tracker_update(MacTracker* tracker, GuardianEvent* event);

// Get the entry for a MAC, or NULL if not tracked
MacTrackerEntry* mac_tracker_get_entry(MacTracker* tracker, const uint8_t mac[6]);

// Count events from this MAC within the repeat window
uint32_t mac_tracker_get_repeat_count(MacTracker* tracker, const uint8_t mac[6], uint32_t now);

// Check if this MAC has triggered multiple event types
bool mac_tracker_has_cross_type(MacTracker* tracker, const uint8_t mac[6]);
```

- [ ] **Step 4: Write `mac_tracker.c`**

```c
// guardian_shield/engine/mac_tracker.c
#include "mac_tracker.h"
#include <string.h>
#include <stdlib.h>

struct MacTracker {
    MacTrackerEntry entries[MAC_TRACKER_MAX_ENTRIES];
};

MacTracker* mac_tracker_alloc(void) {
    MacTracker* tracker = malloc(sizeof(MacTracker));
    memset(tracker, 0, sizeof(MacTracker));
    return tracker;
}

void mac_tracker_free(MacTracker* tracker) {
    free(tracker);
}

static bool mac_equal(const uint8_t a[6], const uint8_t b[6]) {
    return memcmp(a, b, 6) == 0;
}

static bool mac_is_zero(const uint8_t mac[6]) {
    for(int i = 0; i < 6; i++) {
        if(mac[i] != 0) return false;
    }
    return true;
}

MacTrackerEntry* mac_tracker_get_entry(MacTracker* tracker, const uint8_t mac[6]) {
    for(int i = 0; i < MAC_TRACKER_MAX_ENTRIES; i++) {
        if(tracker->entries[i].active && mac_equal(tracker->entries[i].mac, mac)) {
            return &tracker->entries[i];
        }
    }
    return NULL;
}

static MacTrackerEntry* mac_tracker_get_or_create(MacTracker* tracker, const uint8_t mac[6]) {
    // Find existing
    MacTrackerEntry* entry = mac_tracker_get_entry(tracker, mac);
    if(entry) return entry;

    // Find empty slot
    for(int i = 0; i < MAC_TRACKER_MAX_ENTRIES; i++) {
        if(!tracker->entries[i].active) {
            entry = &tracker->entries[i];
            memset(entry, 0, sizeof(MacTrackerEntry));
            memcpy(entry->mac, mac, 6);
            entry->active = true;
            return entry;
        }
    }

    // Full — evict oldest (entry with lowest most-recent timestamp)
    uint32_t oldest_ts = UINT32_MAX;
    int oldest_idx = 0;
    for(int i = 0; i < MAC_TRACKER_MAX_ENTRIES; i++) {
        uint32_t latest = 0;
        for(int j = 0; j < tracker->entries[i].ts_count; j++) {
            if(tracker->entries[i].timestamps[j] > latest) {
                latest = tracker->entries[i].timestamps[j];
            }
        }
        if(latest < oldest_ts) {
            oldest_ts = latest;
            oldest_idx = i;
        }
    }
    entry = &tracker->entries[oldest_idx];
    memset(entry, 0, sizeof(MacTrackerEntry));
    memcpy(entry->mac, mac, 6);
    entry->active = true;
    return entry;
}

static void add_timestamp(MacTrackerEntry* entry, uint32_t ts) {
    entry->timestamps[entry->ts_head] = ts;
    entry->ts_head = (entry->ts_head + 1) % MAC_TRACKER_MAX_TIMESTAMPS;
    if(entry->ts_count < MAC_TRACKER_MAX_TIMESTAMPS) entry->ts_count++;
}

static void check_probe_scan(MacTrackerEntry* entry, const GuardianEvent* event) {
    if(entry->is_scanner) return;  // Already flagged
    if(event->type != EventTypeProbeBroadcast && event->type != EventTypeProbeDirected) return;
    if(event->ssid[0] == '\0') return;  // Empty SSIDs excluded

    uint32_t now = event->timestamp;

    // Add SSID if not already in recent set
    bool found = false;
    for(int i = 0; i < entry->ssid_count; i++) {
        if(strcmp(entry->recent_ssids[i].ssid, event->ssid) == 0) {
            entry->recent_ssids[i].timestamp = now;
            found = true;
            break;
        }
    }

    if(!found) {
        // Add to set (evict oldest if full)
        int slot = entry->ssid_count;
        if(slot >= MAC_TRACKER_MAX_SSIDS) {
            // Find oldest
            uint32_t oldest = UINT32_MAX;
            slot = 0;
            for(int i = 0; i < MAC_TRACKER_MAX_SSIDS; i++) {
                if(entry->recent_ssids[i].timestamp < oldest) {
                    oldest = entry->recent_ssids[i].timestamp;
                    slot = i;
                }
            }
        } else {
            entry->ssid_count++;
        }
        strncpy(entry->recent_ssids[slot].ssid, event->ssid, 32);
        entry->recent_ssids[slot].ssid[32] = '\0';
        entry->recent_ssids[slot].timestamp = now;
    }

    // Count distinct SSIDs within the 10-second window
    int count = 0;
    for(int i = 0; i < entry->ssid_count; i++) {
        if(now - entry->recent_ssids[i].timestamp <= MAC_TRACKER_SCAN_WINDOW_SEC) {
            count++;
        }
    }

    if(count >= MAC_TRACKER_SCAN_SSID_THRESHOLD) {
        entry->is_scanner = true;
    }
}

void mac_tracker_update(MacTracker* tracker, GuardianEvent* event) {
    if(mac_is_zero(event->src_mac)) return;

    MacTrackerEntry* entry = mac_tracker_get_or_create(tracker, event->src_mac);

    entry->total_count++;
    entry->type_flags |= (1 << event->type);
    add_timestamp(entry, event->timestamp);

    // Check for PROBE_SCAN pattern
    check_probe_scan(entry, event);

    // Reclassify if scanner detected
    if(entry->is_scanner &&
       (event->type == EventTypeProbeBroadcast || event->type == EventTypeProbeDirected)) {
        event->type = EventTypeProbeScan;
    }
}

uint32_t mac_tracker_get_repeat_count(MacTracker* tracker, const uint8_t mac[6], uint32_t now) {
    MacTrackerEntry* entry = mac_tracker_get_entry(tracker, mac);
    if(!entry) return 0;

    uint32_t count = 0;
    for(int i = 0; i < entry->ts_count; i++) {
        if(now - entry->timestamps[i] <= MAC_TRACKER_REPEAT_WINDOW_SEC) {
            count++;
        }
    }
    return count;
}

bool mac_tracker_has_cross_type(MacTracker* tracker, const uint8_t mac[6]) {
    MacTrackerEntry* entry = mac_tracker_get_entry(tracker, mac);
    if(!entry) return false;
    // Check if more than one bit is set in type_flags
    return (entry->type_flags & (entry->type_flags - 1)) != 0;
}
```

- [ ] **Step 5: Run MAC tracker tests**

```bash
cd guardian_shield/tests && gcc -Wall -Wextra -std=c11 -I.. -o test_mac_tracker test_mac_tracker.c && ./test_mac_tracker
```

Expected: All 6 tests pass.

- [ ] **Step 6: Commit**

```bash
git add engine/mac_tracker.h engine/mac_tracker.c tests/test_mac_tracker.c
git commit -m "feat: MAC tracker with PROBE_SCAN detection and cross-type correlation"
```

---

## Task 4: Threat Scorer (Pure Logic + Host Tests)

**Files:**
- Create: `guardian_shield/engine/threat_scorer.h`
- Create: `guardian_shield/engine/threat_scorer.c`
- Create: `guardian_shield/tests/test_scorer.c`

- [ ] **Step 1: Write failing scorer tests**

```c
// guardian_shield/tests/test_scorer.c
#include "test_stubs.h"
#include "../guardian_shield.h"
#include "../engine/mac_tracker.h"
#include "../engine/mac_tracker.c"
#include "../engine/threat_scorer.h"
#include "../engine/threat_scorer.c"

static int tests_run = 0;
static int tests_passed = 0;

#define ASSERT(cond, msg) do { \
    tests_run++; \
    if(!(cond)) { \
        printf("FAIL: %s (line %d): %s\n", __func__, __LINE__, msg); \
    } else { \
        tests_passed++; \
    } \
} while(0)

static void test_base_severity(void) {
    MacTracker* t = mac_tracker_alloc();
    GuardianEvent e = {0};

    e.type = EventTypeBeacon;
    e.rssi = -60;
    threat_scorer_score(&e, t, NULL);
    ASSERT(e.severity == SeverityLow, "beacon should be LOW");
    ASSERT(e.score == 10, "beacon base score should be 10");

    memset(&e, 0, sizeof(e));
    e.type = EventTypeDeauth;
    e.rssi = -60;
    threat_scorer_score(&e, t, NULL);
    ASSERT(e.severity == SeverityCritical, "deauth should be CRITICAL");
    ASSERT(e.score == 85, "deauth base score should be 85");

    mac_tracker_free(t);
}

static void test_rssi_boost_close(void) {
    MacTracker* t = mac_tracker_alloc();
    GuardianEvent e = {0};
    e.type = EventTypeProbeBroadcast;
    e.rssi = -25;  // Very close, > -30
    threat_scorer_score(&e, t, NULL);
    ASSERT(e.score == 40, "LOW(10) + RSSI_CLOSE(+30) = 40");

    mac_tracker_free(t);
}

static void test_rssi_reduction_far(void) {
    MacTracker* t = mac_tracker_alloc();
    GuardianEvent e = {0};
    e.type = EventTypeProbeBroadcast;
    e.rssi = -80;  // Far away, < -70
    threat_scorer_score(&e, t, NULL);
    ASSERT(e.score == 0, "LOW(10) + RSSI_FAR(-10) = 0, clamped");

    mac_tracker_free(t);
}

static void test_score_clamp_to_100(void) {
    MacTracker* t = mac_tracker_alloc();
    GuardianEvent e = {0};
    e.type = EventTypeDeauth;
    e.rssi = -25;  // Close: +30
    // base 85 + rssi 30 = 115, should clamp to 100
    threat_scorer_score(&e, t, NULL);
    ASSERT(e.score == 100, "should clamp to 100");

    mac_tracker_free(t);
}

static void test_severity_from_final_score(void) {
    MacTracker* t = mac_tracker_alloc();
    GuardianEvent e = {0};

    // Medium range: score 35-59
    e.type = EventTypeProbeDirected;
    e.rssi = -60;  // No RSSI modifier
    threat_scorer_score(&e, t, NULL);
    ASSERT(e.severity == SeverityMedium, "score 35 should be MEDIUM");

    mac_tracker_free(t);
}

static void test_connection_lost_not_scored(void) {
    MacTracker* t = mac_tracker_alloc();
    GuardianEvent e = {0};
    e.type = EventTypeConnectionLost;
    threat_scorer_score(&e, t, NULL);
    ASSERT(e.score == 0, "CONNECTION_LOST should have score 0");
    ASSERT(e.severity == SeverityNone, "CONNECTION_LOST should have no severity");

    mac_tracker_free(t);
}

int main(void) {
    printf("=== Threat Scorer Tests ===\n");
    test_base_severity();
    test_rssi_boost_close();
    test_rssi_reduction_far();
    test_score_clamp_to_100();
    test_severity_from_final_score();
    test_connection_lost_not_scored();
    printf("\n%d/%d tests passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
```

- [ ] **Step 2: Write `threat_scorer.h`**

```c
// guardian_shield/engine/threat_scorer.h
#pragma once

#include "../guardian_shield.h"
#include "mac_tracker.h"

// Score an event: sets event->severity and event->score based on type + modifiers.
// Requires a MacTracker for repeat-count and cross-type modifiers.
// Pass NULL for tracker if unavailable (only base score + RSSI will apply).
// Pass whitelist to force score=0 for known MACs. Pass NULL to skip whitelist check.
void threat_scorer_score(GuardianEvent* event, MacTracker* tracker, const Whitelist* whitelist);
```

- [ ] **Step 3: Write `threat_scorer.c`**

```c
// guardian_shield/engine/threat_scorer.c
#include "threat_scorer.h"
#include "../config/config_manager.h"

static int base_score_for_type(GuardianEventType type) {
    switch(type) {
    case EventTypeBeacon:        return 10;
    case EventTypeProbeBroadcast: return 10;
    case EventTypeProbeDirected: return 35;
    case EventTypeProbeScan:     return 60;
    case EventTypeDeauth:        return 85;
    case EventTypePwnagotchi:    return 85;
    default:                     return 0;
    }
}

static int rssi_modifier(int8_t rssi) {
    if(rssi == 0) return 0;  // No RSSI data
    if(rssi > -30) return 30;
    if(rssi > -50) return 15;
    if(rssi > -70) return 0;
    return -10;
}

static int repeat_modifier(uint32_t count) {
    if(count >= 8) return 30;
    if(count >= 4) return 20;
    if(count >= 2) return 10;
    return 0;
}

static GuardianSeverity severity_from_score(int score) {
    if(score >= 75) return SeverityCritical;
    if(score >= 50) return SeverityHigh;
    if(score >= 25) return SeverityMedium;
    return SeverityLow;
}

void threat_scorer_score(GuardianEvent* event, MacTracker* tracker, const Whitelist* whitelist) {
    // Internal events are not scored
    if(event->type == EventTypeConnectionLost || event->type == EventTypeSessionSummary) {
        event->score = 0;
        event->severity = SeverityNone;
        return;
    }

    // Whitelist check: known MACs get score 0 (still logged, never alerted)
    if(whitelist && whitelist_manager_check(whitelist, event->src_mac)) {
        event->score = 0;
        event->severity = SeverityLow;
        return;
    }

    int score = base_score_for_type(event->type);
    score += rssi_modifier(event->rssi);

    if(tracker) {
        uint32_t repeats = mac_tracker_get_repeat_count(tracker, event->src_mac, event->timestamp);
        score += repeat_modifier(repeats);

        if(mac_tracker_has_cross_type(tracker, event->src_mac)) {
            score += 40;
        }
    }

    // Clamp
    if(score < 0) score = 0;
    if(score > 100) score = 100;

    event->score = (uint8_t)score;
    event->severity = severity_from_score(score);
}
```

- [ ] **Step 4: Run scorer tests**

```bash
cd guardian_shield/tests && gcc -Wall -Wextra -std=c11 -I.. -o test_scorer test_scorer.c && ./test_scorer
```

Expected: All 6 tests pass.

- [ ] **Step 5: Run all host tests**

```bash
cd guardian_shield/tests && make
```

Expected: All three test suites (parser, scorer, mac_tracker) pass.

- [ ] **Step 6: Commit**

```bash
git add engine/threat_scorer.h engine/threat_scorer.c tests/test_scorer.c
git commit -m "feat: threat scoring engine with RSSI, repeat, and cross-type modifiers"
```

---

## Task 5: Config & Whitelist Manager

**Files:**
- Create: `guardian_shield/config/config_manager.h`
- Create: `guardian_shield/config/config_manager.c`

These use Flipper's Storage API so they can only be tested on-device.

- [ ] **Step 1: Write `config_manager.h`**

```c
// guardian_shield/config/config_manager.h
#pragma once

#include "../guardian_shield.h"

#define GUARDIAN_DATA_DIR "/ext/apps_data/guardian_shield"
#define GUARDIAN_CONFIG_PATH GUARDIAN_DATA_DIR "/config.json"
#define GUARDIAN_WHITELIST_PATH GUARDIAN_DATA_DIR "/whitelist.json"
#define GUARDIAN_SESSIONS_DIR GUARDIAN_DATA_DIR "/sessions"

#define WHITELIST_MAX_ENTRIES 32

typedef struct {
    uint8_t mac[6];
    char label[32];
} WhitelistEntry;

typedef struct {
    WhitelistEntry entries[WHITELIST_MAX_ENTRIES];
    uint8_t count;
} Whitelist;

// Load config from SD. Returns true if loaded, false if defaults were used.
bool config_manager_load(Storage* storage, GuardianConfig* config);

// Save config to SD.
bool config_manager_save(Storage* storage, const GuardianConfig* config);

// Set defaults (called if no config file exists).
void config_manager_set_defaults(GuardianConfig* config);

// Load whitelist from SD.
bool whitelist_manager_load(Storage* storage, Whitelist* whitelist);

// Save whitelist to SD.
bool whitelist_manager_save(Storage* storage, const Whitelist* whitelist);

// Check if a MAC is whitelisted.
bool whitelist_manager_check(const Whitelist* whitelist, const uint8_t mac[6]);

// Add a MAC to the whitelist. Returns false if full.
bool whitelist_manager_add(Whitelist* whitelist, const uint8_t mac[6], const char* label);

// Remove a MAC from the whitelist by index.
void whitelist_manager_remove(Whitelist* whitelist, uint8_t index);
```

- [ ] **Step 2: Write `config_manager.c`**

```c
// guardian_shield/config/config_manager.c
#include "config_manager.h"
#include <storage/storage.h>
#include <toolbox/stream/file_stream.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

// ─── Defaults ───

void config_manager_set_defaults(GuardianConfig* config) {
    strncpy(config->honeypot.ssid, "NETGEAR_5G_Guest", sizeof(config->honeypot.ssid));
    config->honeypot.broadcast = true;
    config->honeypot.sniff_probes = true;
    config->honeypot.sniff_deauths = true;
    config->honeypot.sniff_beacons = false;
    config->honeypot.detect_pwnagotchi = true;

    config->alerts.screen.enabled = true;
    config->alerts.screen.threshold = SeverityLow;
    config->alerts.led.enabled = true;
    config->alerts.led.threshold = SeverityMedium;
    config->alerts.vibration.enabled = true;
    config->alerts.vibration.threshold = SeverityHigh;
    config->alerts.speaker.enabled = true;
    config->alerts.speaker.threshold = SeverityCritical;
}

// ─── Simple key:value config format ───
// Using a flat text format instead of JSON to avoid needing a JSON library.
// Format: key=value, one per line.

static bool write_config_line(Stream* stream, const char* key, const char* value) {
    FuriString* line = furi_string_alloc_printf("%s=%s\n", key, value);
    bool ok = stream_write_string(stream, line);
    furi_string_free(line);
    return ok;
}

static bool write_config_bool(Stream* stream, const char* key, bool value) {
    return write_config_line(stream, key, value ? "true" : "false");
}

static bool write_config_int(Stream* stream, const char* key, int value) {
    char buf[12];
    snprintf(buf, sizeof(buf), "%d", value);
    return write_config_line(stream, key, buf);
}

bool config_manager_save(Storage* storage, const GuardianConfig* config) {
    storage_simply_mkdir(storage, GUARDIAN_DATA_DIR);

    Stream* stream = file_stream_alloc(storage);
    if(!file_stream_open(stream, GUARDIAN_CONFIG_PATH, FSAM_WRITE, FSOM_CREATE_ALWAYS)) {
        stream_free(stream);
        return false;
    }

    write_config_line(stream, "honeypot.ssid", config->honeypot.ssid);
    write_config_bool(stream, "honeypot.broadcast", config->honeypot.broadcast);
    write_config_bool(stream, "honeypot.sniff_probes", config->honeypot.sniff_probes);
    write_config_bool(stream, "honeypot.sniff_deauths", config->honeypot.sniff_deauths);
    write_config_bool(stream, "honeypot.sniff_beacons", config->honeypot.sniff_beacons);
    write_config_bool(stream, "honeypot.detect_pwnagotchi", config->honeypot.detect_pwnagotchi);

    write_config_bool(stream, "alerts.screen.enabled", config->alerts.screen.enabled);
    write_config_int(stream, "alerts.screen.threshold", config->alerts.screen.threshold);
    write_config_bool(stream, "alerts.led.enabled", config->alerts.led.enabled);
    write_config_int(stream, "alerts.led.threshold", config->alerts.led.threshold);
    write_config_bool(stream, "alerts.vibration.enabled", config->alerts.vibration.enabled);
    write_config_int(stream, "alerts.vibration.threshold", config->alerts.vibration.threshold);
    write_config_bool(stream, "alerts.speaker.enabled", config->alerts.speaker.enabled);
    write_config_int(stream, "alerts.speaker.threshold", config->alerts.speaker.threshold);

    stream_free(stream);
    return true;
}

static bool parse_line(const char* line, char* key, size_t key_size, char* value, size_t val_size) {
    const char* eq = strchr(line, '=');
    if(!eq) return false;
    size_t klen = eq - line;
    if(klen >= key_size) return false;
    memcpy(key, line, klen);
    key[klen] = '\0';
    strncpy(value, eq + 1, val_size - 1);
    value[val_size - 1] = '\0';
    // Trim trailing newline
    size_t vlen = strlen(value);
    while(vlen > 0 && (value[vlen - 1] == '\n' || value[vlen - 1] == '\r')) {
        value[--vlen] = '\0';
    }
    return true;
}

static bool parse_bool(const char* value) {
    return strcmp(value, "true") == 0;
}

bool config_manager_load(Storage* storage, GuardianConfig* config) {
    config_manager_set_defaults(config);

    Stream* stream = file_stream_alloc(storage);
    if(!file_stream_open(stream, GUARDIAN_CONFIG_PATH, FSAM_READ, FSOM_OPEN_EXISTING)) {
        stream_free(stream);
        return false;
    }

    FuriString* line = furi_string_alloc();
    char key[64], value[64];

    while(stream_read_line(stream, line)) {
        if(!parse_line(furi_string_get_cstr(line), key, sizeof(key), value, sizeof(value)))
            continue;

        if(strcmp(key, "honeypot.ssid") == 0)
            strncpy(config->honeypot.ssid, value, sizeof(config->honeypot.ssid) - 1);
        else if(strcmp(key, "honeypot.broadcast") == 0)
            config->honeypot.broadcast = parse_bool(value);
        else if(strcmp(key, "honeypot.sniff_probes") == 0)
            config->honeypot.sniff_probes = parse_bool(value);
        else if(strcmp(key, "honeypot.sniff_deauths") == 0)
            config->honeypot.sniff_deauths = parse_bool(value);
        else if(strcmp(key, "honeypot.sniff_beacons") == 0)
            config->honeypot.sniff_beacons = parse_bool(value);
        else if(strcmp(key, "honeypot.detect_pwnagotchi") == 0)
            config->honeypot.detect_pwnagotchi = parse_bool(value);
        else if(strcmp(key, "alerts.screen.enabled") == 0)
            config->alerts.screen.enabled = parse_bool(value);
        else if(strcmp(key, "alerts.screen.threshold") == 0)
            config->alerts.screen.threshold = atoi(value);
        else if(strcmp(key, "alerts.led.enabled") == 0)
            config->alerts.led.enabled = parse_bool(value);
        else if(strcmp(key, "alerts.led.threshold") == 0)
            config->alerts.led.threshold = atoi(value);
        else if(strcmp(key, "alerts.vibration.enabled") == 0)
            config->alerts.vibration.enabled = parse_bool(value);
        else if(strcmp(key, "alerts.vibration.threshold") == 0)
            config->alerts.vibration.threshold = atoi(value);
        else if(strcmp(key, "alerts.speaker.enabled") == 0)
            config->alerts.speaker.enabled = parse_bool(value);
        else if(strcmp(key, "alerts.speaker.threshold") == 0)
            config->alerts.speaker.threshold = atoi(value);
    }

    furi_string_free(line);
    stream_free(stream);
    return true;
}

// ─── Whitelist ───

static void mac_to_string(const uint8_t mac[6], char* out) {
    snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static bool string_to_mac(const char* str, uint8_t mac[6]) {
    unsigned int m[6];
    if(sscanf(str, "%02X:%02X:%02X:%02X:%02X:%02X", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6)
        return false;
    for(int i = 0; i < 6; i++) mac[i] = (uint8_t)m[i];
    return true;
}

bool whitelist_manager_save(Storage* storage, const Whitelist* whitelist) {
    storage_simply_mkdir(storage, GUARDIAN_DATA_DIR);

    Stream* stream = file_stream_alloc(storage);
    if(!file_stream_open(stream, GUARDIAN_WHITELIST_PATH, FSAM_WRITE, FSOM_CREATE_ALWAYS)) {
        stream_free(stream);
        return false;
    }

    for(int i = 0; i < whitelist->count; i++) {
        char mac_str[18];
        mac_to_string(whitelist->entries[i].mac, mac_str);
        FuriString* line = furi_string_alloc_printf("%s|%s\n", mac_str, whitelist->entries[i].label);
        stream_write_string(stream, line);
        furi_string_free(line);
    }

    stream_free(stream);
    return true;
}

bool whitelist_manager_load(Storage* storage, Whitelist* whitelist) {
    memset(whitelist, 0, sizeof(Whitelist));

    Stream* stream = file_stream_alloc(storage);
    if(!file_stream_open(stream, GUARDIAN_WHITELIST_PATH, FSAM_READ, FSOM_OPEN_EXISTING)) {
        stream_free(stream);
        return false;
    }

    FuriString* line = furi_string_alloc();
    while(stream_read_line(stream, line) && whitelist->count < WHITELIST_MAX_ENTRIES) {
        const char* s = furi_string_get_cstr(line);
        const char* sep = strchr(s, '|');
        if(!sep) continue;

        char mac_str[18];
        size_t mlen = sep - s;
        if(mlen >= sizeof(mac_str)) continue;
        memcpy(mac_str, s, mlen);
        mac_str[mlen] = '\0';

        WhitelistEntry* entry = &whitelist->entries[whitelist->count];
        if(!string_to_mac(mac_str, entry->mac)) continue;

        const char* label = sep + 1;
        strncpy(entry->label, label, sizeof(entry->label) - 1);
        // Trim newline from label
        size_t llen = strlen(entry->label);
        while(llen > 0 && (entry->label[llen - 1] == '\n' || entry->label[llen - 1] == '\r')) {
            entry->label[--llen] = '\0';
        }

        whitelist->count++;
    }

    furi_string_free(line);
    stream_free(stream);
    return true;
}

bool whitelist_manager_check(const Whitelist* whitelist, const uint8_t mac[6]) {
    for(int i = 0; i < whitelist->count; i++) {
        if(memcmp(whitelist->entries[i].mac, mac, 6) == 0) return true;
    }
    return false;
}

bool whitelist_manager_add(Whitelist* whitelist, const uint8_t mac[6], const char* label) {
    if(whitelist->count >= WHITELIST_MAX_ENTRIES) return false;
    WhitelistEntry* entry = &whitelist->entries[whitelist->count];
    memcpy(entry->mac, mac, 6);
    strncpy(entry->label, label ? label : "", sizeof(entry->label) - 1);
    entry->label[sizeof(entry->label) - 1] = '\0';
    whitelist->count++;
    return true;
}

void whitelist_manager_remove(Whitelist* whitelist, uint8_t index) {
    if(index >= whitelist->count) return;
    // Shift entries down
    for(int i = index; i < whitelist->count - 1; i++) {
        whitelist->entries[i] = whitelist->entries[i + 1];
    }
    whitelist->count--;
}
```

- [ ] **Step 3: Add whitelist to app struct in `guardian_shield.h`**

Add to the `GuardianApp` struct:

```c
#include "config/config_manager.h"
// ...
struct GuardianApp {
    // ... existing fields ...
    Whitelist whitelist;
};
```

- [ ] **Step 4: Build with ufbt**

```bash
cd guardian_shield && ufbt
```

Expected: Compiles successfully.

- [ ] **Step 5: Commit**

```bash
git add config/ guardian_shield.h
git commit -m "feat: config and whitelist manager with SD card persistence"
```

---

## Task 6: Event Logger

**Files:**
- Create: `guardian_shield/logging/event_logger.h`
- Create: `guardian_shield/logging/event_logger.c`

- [ ] **Step 1: Write `event_logger.h`**

```c
// guardian_shield/logging/event_logger.h
#pragma once

#include "../guardian_shield.h"
#include <storage/storage.h>

typedef struct EventLogger EventLogger;

EventLogger* event_logger_alloc(Storage* storage);
void event_logger_free(EventLogger* logger);

// Start a new session. Creates a timestamped NDJSON file.
bool event_logger_start_session(EventLogger* logger);

// Log a single event as one NDJSON line.
void event_logger_log_event(EventLogger* logger, const GuardianEvent* event);

// End session: writes SESSION_SUMMARY line and closes the file.
void event_logger_end_session(EventLogger* logger, uint32_t total_events,
                               uint32_t unique_macs, uint32_t duration_sec);

// Get the current session filename (for display).
const char* event_logger_get_session_name(EventLogger* logger);
```

- [ ] **Step 2: Write `event_logger.c`**

```c
// guardian_shield/logging/event_logger.c
#include "event_logger.h"
#include "../config/config_manager.h"
#include <toolbox/stream/file_stream.h>
#include <furi_hal_rtc.h>
#include <stdio.h>

struct EventLogger {
    Storage* storage;
    Stream* stream;
    char session_name[64];
    bool session_active;
};

EventLogger* event_logger_alloc(Storage* storage) {
    EventLogger* logger = malloc(sizeof(EventLogger));
    memset(logger, 0, sizeof(EventLogger));
    logger->storage = storage;
    return logger;
}

void event_logger_free(EventLogger* logger) {
    if(logger->stream) {
        stream_free(logger->stream);
    }
    free(logger);
}

static const char* event_type_to_string(GuardianEventType type) {
    switch(type) {
    case EventTypeBeacon:        return "BEACON";
    case EventTypeProbeBroadcast: return "PROBE_BROADCAST";
    case EventTypeProbeDirected: return "PROBE_DIRECTED";
    case EventTypeProbeScan:     return "PROBE_SCAN";
    case EventTypeDeauth:        return "DEAUTH";
    case EventTypePwnagotchi:    return "PWNAGOTCHI";
    case EventTypeConnectionLost: return "CONNECTION_LOST";
    case EventTypeSessionSummary: return "SESSION_SUMMARY";
    default:                     return "UNKNOWN";
    }
}

static const char* severity_to_string(GuardianSeverity sev) {
    switch(sev) {
    case SeverityLow:      return "LOW";
    case SeverityMedium:   return "MEDIUM";
    case SeverityHigh:     return "HIGH";
    case SeverityCritical: return "CRITICAL";
    default:               return "NONE";
    }
}

bool event_logger_start_session(EventLogger* logger) {
    storage_simply_mkdir(logger->storage, GUARDIAN_DATA_DIR);
    storage_simply_mkdir(logger->storage, GUARDIAN_SESSIONS_DIR);

    FuriHalRtcDateTime dt;
    furi_hal_rtc_get_datetime(&dt);

    snprintf(logger->session_name, sizeof(logger->session_name),
             "%04d-%02d-%02d_%02d%02d%02d",
             dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second);

    char path[128];
    snprintf(path, sizeof(path), "%s/%s.ndjson", GUARDIAN_SESSIONS_DIR, logger->session_name);

    logger->stream = file_stream_alloc(logger->storage);
    if(!file_stream_open(logger->stream, path, FSAM_WRITE, FSOM_CREATE_ALWAYS)) {
        stream_free(logger->stream);
        logger->stream = NULL;
        return false;
    }

    logger->session_active = true;
    return true;
}

void event_logger_log_event(EventLogger* logger, const GuardianEvent* event) {
    if(!logger->session_active || !logger->stream) return;

    // Format timestamp
    FuriHalRtcDateTime dt;
    furi_hal_rtc_get_datetime(&dt);

    char mac_str[18];
    snprintf(mac_str, sizeof(mac_str), "%02X:%02X:%02X:%02X:%02X:%02X",
             event->src_mac[0], event->src_mac[1], event->src_mac[2],
             event->src_mac[3], event->src_mac[4], event->src_mac[5]);

    // Build NDJSON line — manual formatting to avoid JSON library dependency
    FuriString* line = furi_string_alloc_printf(
        "{\"id\":%lu,\"ts\":\"%04d-%02d-%02dT%02d:%02d:%02d\","
        "\"type\":\"%s\",\"severity\":\"%s\",\"score\":%d,"
        "\"src_mac\":\"%s\",\"rssi\":%d",
        (unsigned long)event->id,
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second,
        event_type_to_string(event->type),
        severity_to_string(event->severity),
        event->score,
        mac_str,
        event->rssi);

    // Add details based on type
    if(event->ssid[0]) {
        furi_string_cat_printf(line, ",\"details\":{\"ssid\":\"%s\"", event->ssid);
        if(event->channel > 0) {
            furi_string_cat_printf(line, ",\"channel\":%d", event->channel);
        }
        furi_string_cat_printf(line, "}");
    } else if(event->channel > 0) {
        furi_string_cat_printf(line, ",\"details\":{\"channel\":%d}", event->channel);
    }

    // Add raw line (escape quotes)
    if(event->raw[0]) {
        furi_string_cat_printf(line, ",\"raw\":\"");
        for(const char* p = event->raw; *p; p++) {
            if(*p == '"') furi_string_cat_printf(line, "\\\"");
            else if(*p == '\\') furi_string_cat_printf(line, "\\\\");
            else furi_string_push_back(line, *p);
        }
        furi_string_cat_printf(line, "\"");
    }

    furi_string_cat_printf(line, "}\n");

    stream_write_string(logger->stream, line);
    furi_string_free(line);
}

void event_logger_end_session(EventLogger* logger, uint32_t total_events,
                               uint32_t unique_macs, uint32_t duration_sec) {
    if(!logger->session_active || !logger->stream) return;

    FuriHalRtcDateTime dt;
    furi_hal_rtc_get_datetime(&dt);

    FuriString* summary = furi_string_alloc_printf(
        "{\"type\":\"SESSION_SUMMARY\","
        "\"ts\":\"%04d-%02d-%02dT%02d:%02d:%02d\","
        "\"total_events\":%lu,\"unique_macs\":%lu,\"duration_sec\":%lu}\n",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second,
        (unsigned long)total_events,
        (unsigned long)unique_macs,
        (unsigned long)duration_sec);

    stream_write_string(logger->stream, summary);
    furi_string_free(summary);

    stream_free(logger->stream);
    logger->stream = NULL;
    logger->session_active = false;
}

const char* event_logger_get_session_name(EventLogger* logger) {
    return logger->session_name;
}
```

- [ ] **Step 3: Build with ufbt**

```bash
cd guardian_shield && ufbt
```

Expected: Compiles.

- [ ] **Step 4: Commit**

```bash
git add logging/
git commit -m "feat: NDJSON event logger with session management"
```

---

## Task 7: Alert Engine

**Files:**
- Create: `guardian_shield/engine/alert_engine.h`
- Create: `guardian_shield/engine/alert_engine.c`

- [ ] **Step 1: Write `alert_engine.h`**

```c
// guardian_shield/engine/alert_engine.h
#pragma once

#include "../guardian_shield.h"
#include <notification/notification_messages.h>

typedef struct AlertEngine AlertEngine;

AlertEngine* alert_engine_alloc(NotificationApp* notifications);
void alert_engine_free(AlertEngine* engine);

// Fire alerts for an event based on the alert config.
// Checks each channel's threshold against event severity.
void alert_engine_fire(AlertEngine* engine, const GuardianEvent* event, const AlertConfig* config);
```

- [ ] **Step 2: Write `alert_engine.c`**

```c
// guardian_shield/engine/alert_engine.c
#include "alert_engine.h"
#include <furi_hal_speaker.h>
#include <furi.h>

struct AlertEngine {
    NotificationApp* notifications;
};

AlertEngine* alert_engine_alloc(NotificationApp* notifications) {
    AlertEngine* engine = malloc(sizeof(AlertEngine));
    engine->notifications = notifications;
    return engine;
}

void alert_engine_free(AlertEngine* engine) {
    free(engine);
}

static bool should_alert(const AlertChannelConfig* channel, GuardianSeverity severity) {
    if(!channel->enabled) return false;
    if(severity == SeverityNone) return false;
    return severity >= channel->threshold;
}

static void fire_led(AlertEngine* engine, GuardianSeverity severity) {
    switch(severity) {
    case SeverityCritical:
        notification_message(engine->notifications, &sequence_blink_red_100);
        break;
    case SeverityHigh:
        // Orange = red + green
        notification_message(engine->notifications, &sequence_blink_yellow_100);
        break;
    case SeverityMedium:
        notification_message(engine->notifications, &sequence_blink_yellow_100);
        break;
    default:
        notification_message(engine->notifications, &sequence_blink_green_100);
        break;
    }
}

static void fire_vibration(AlertEngine* engine, GuardianSeverity severity) {
    if(severity >= SeverityCritical) {
        notification_message(engine->notifications, &sequence_double_vibro);
    } else {
        notification_message(engine->notifications, &sequence_single_vibro);
    }
}

static void fire_speaker(GuardianSeverity severity) {
    // Attempt direct speaker control for maximum volume
    if(!furi_hal_speaker_acquire(1000)) {
        // Fallback: can't acquire speaker, skip
        return;
    }

    // 4-step ascending tone: 880, 1100, 1400, 1760 Hz
    // Each step 125ms, 500ms total pattern, repeated 3x for CRITICAL
    const float freqs[] = {880.0f, 1100.0f, 1400.0f, 1760.0f};
    int repeats = (severity >= SeverityCritical) ? 3 : 1;

    for(int r = 0; r < repeats; r++) {
        for(int i = 0; i < 4; i++) {
            furi_hal_speaker_start(freqs[i], 1.0f);  // Max volume
            furi_delay_ms(125);
        }
        furi_hal_speaker_stop();
        if(r < repeats - 1) {
            furi_delay_ms(100);  // Brief pause between repeats
        }
    }

    furi_hal_speaker_release();
}

void alert_engine_fire(AlertEngine* engine, const GuardianEvent* event, const AlertConfig* config) {
    if(event->severity == SeverityNone) return;

    // LED
    if(should_alert(&config->led, event->severity)) {
        fire_led(engine, event->severity);
    }

    // Vibration
    if(should_alert(&config->vibration, event->severity)) {
        fire_vibration(engine, event->severity);
    }

    // Speaker (runs on calling thread — blocks for duration of tone)
    if(should_alert(&config->speaker, event->severity)) {
        fire_speaker(event->severity);
    }
}
```

- [ ] **Step 3: Build with ufbt**

```bash
cd guardian_shield && ufbt
```

Expected: Compiles.

- [ ] **Step 4: Commit**

```bash
git add engine/alert_engine.h engine/alert_engine.c
git commit -m "feat: alert engine with LED, vibration, and loud speaker support"
```

---

## Task 8: UART Manager

**Files:**
- Create: `guardian_shield/uart/uart_manager.h` (already exists as header, now implement)
- Create: `guardian_shield/uart/uart_manager.c`

- [ ] **Step 1: Write `uart_manager.h`**

```c
// guardian_shield/uart/uart_manager.h
#pragma once

#include "../guardian_shield.h"

typedef struct UartManager UartManager;

typedef void (*UartEventCallback)(GuardianEvent* event, void* context);

UartManager* uart_manager_alloc(void);
void uart_manager_free(UartManager* mgr);

// Set callback for parsed events (called on worker thread)
void uart_manager_set_event_callback(UartManager* mgr, UartEventCallback cb, void* ctx);

// Set honeypot SSID for the parser to distinguish directed probes
void uart_manager_set_honeypot_ssid(UartManager* mgr, const char* ssid);

// Start UART communication: power on ESP32, init serial, start worker
void uart_manager_start(UartManager* mgr);

// Stop UART: send stopscan, stop worker, deinit serial, power off
void uart_manager_stop(UartManager* mgr);

// Send a command to Marauder (newline appended automatically)
void uart_manager_send_command(UartManager* mgr, const char* cmd);

// Enable/disable sniff modes for cycling
void uart_manager_configure_cycling(UartManager* mgr,
                                     bool sniff_probes, bool sniff_deauths,
                                     bool sniff_beacons, bool detect_pwnagotchi);

// Start the sniff cycle rotation
void uart_manager_start_cycling(UartManager* mgr);

// Pin current mode (don't cycle) for a duration — called on CRITICAL events
void uart_manager_pin_mode(UartManager* mgr, uint32_t duration_ms);

// Connection health status
typedef enum {
    UartHealthOk,
    UartHealthChecking,
    UartHealthError,
} UartHealthStatus;

UartHealthStatus uart_manager_get_health(UartManager* mgr);
```

- [ ] **Step 2: Write `uart_manager.c`**

This is the largest single file. It manages the UART worker thread, command queue, sniff cycling, and health monitoring.

```c
// guardian_shield/uart/uart_manager.c
#include "uart_manager.h"
#include "marauder_parser.h"
#include <furi_hal_serial.h>
#include <furi_hal_power.h>
#include <furi.h>

#define UART_BAUD 115200
#define RX_BUF_SIZE 1024
#define LINE_BUF_SIZE 256
#define CMD_QUEUE_SIZE 8
#define CYCLE_INTERVAL_MS 30000
#define HEALTH_TIMEOUT_MS 30000
#define CMD_ACK_TIMEOUT_MS 2000

typedef enum {
    WorkerEvtStop = (1 << 0),
    WorkerEvtRxData = (1 << 1),
    WorkerEvtSendCmd = (1 << 2),
    WorkerEvtCycle = (1 << 3),
} WorkerEvtFlags;

typedef enum {
    SniffModeProbe,
    SniffModeDeauth,
    SniffModePwnagotchi,
    SniffModeBeacon,
    SniffModeCount,
} SniffMode;

struct UartManager {
    FuriHalSerialHandle* serial;
    FuriThread* worker_thread;
    FuriStreamBuffer* rx_stream;
    FuriTimer* cycle_timer;

    MarauderParser* parser;
    UartEventCallback event_cb;
    void* event_ctx;

    // Command queue
    char cmd_queue[CMD_QUEUE_SIZE][LINE_BUF_SIZE];
    volatile uint8_t cmd_head;
    volatile uint8_t cmd_tail;

    // Cycling state
    bool modes_enabled[SniffModeCount];
    SniffMode current_mode;
    bool cycling_active;
    uint32_t pin_until;  // Tick when pin expires (0 = not pinned)

    // Health
    uint32_t last_rx_tick;
    UartHealthStatus health;
    uint8_t retry_count;
};

static const char* sniff_commands[] = {
    [SniffModeProbe] = "sniffprobe",
    [SniffModeDeauth] = "sniffdeauth",
    [SniffModePwnagotchi] = "sniffpwnagotchi",
    [SniffModeBeacon] = "sniffbeacon",
};

// ─── RX Callback (ISR context) ───

static void uart_rx_callback(FuriHalSerialHandle* handle, FuriHalSerialRxEvent event, void* context) {
    UartManager* mgr = context;
    if(event == FuriHalSerialRxEventData) {
        uint8_t data = furi_hal_serial_async_rx(handle);
        furi_stream_buffer_send(mgr->rx_stream, &data, 1, 0);
        furi_thread_flags_set(furi_thread_get_id(mgr->worker_thread), WorkerEvtRxData);
    }
}

// ─── Cycle Timer Callback ───

static void cycle_timer_callback(void* context) {
    UartManager* mgr = context;
    furi_thread_flags_set(furi_thread_get_id(mgr->worker_thread), WorkerEvtCycle);
}

// ─── TX Helper ───

static void uart_tx(UartManager* mgr, const char* cmd) {
    size_t len = strlen(cmd);
    furi_hal_serial_tx(mgr->serial, (uint8_t*)cmd, len);
    furi_hal_serial_tx(mgr->serial, (uint8_t*)"\n", 1);
    furi_hal_serial_tx_wait_complete(mgr->serial);
}

// ─── Find Next Enabled Mode ───

static SniffMode next_enabled_mode(UartManager* mgr, SniffMode after) {
    for(int i = 1; i <= SniffModeCount; i++) {
        SniffMode m = (after + i) % SniffModeCount;
        if(mgr->modes_enabled[m]) return m;
    }
    return SniffModeProbe;  // Fallback
}

// ─── Worker Thread ───

static int32_t uart_worker(void* context) {
    UartManager* mgr = context;
    char line_buf[LINE_BUF_SIZE];
    size_t line_pos = 0;
    uint8_t rx_buf[64];

    while(true) {
        uint32_t flags = furi_thread_flags_wait(
            WorkerEvtStop | WorkerEvtRxData | WorkerEvtCycle,
            FuriFlagWaitAny,
            100);  // 100ms timeout for health checks

        // On timeout, skip to health check
        if(flags == (uint32_t)FuriFlagErrorTimeout) goto health_check;
        // On other errors, retry
        if(flags & FuriFlagError) continue;

        if(flags & WorkerEvtStop) break;

        // Process RX data
        if(flags & WorkerEvtRxData) {
            size_t len;
            while((len = furi_stream_buffer_receive(mgr->rx_stream, rx_buf, sizeof(rx_buf), 0)) > 0) {
                mgr->last_rx_tick = furi_get_tick();
                mgr->health = UartHealthOk;
                mgr->retry_count = 0;

                for(size_t i = 0; i < len; i++) {
                    if(rx_buf[i] == '\n' || rx_buf[i] == '\r') {
                        if(line_pos > 0) {
                            line_buf[line_pos] = '\0';
                            GuardianEvent event = {0};
                            if(marauder_parser_feed_line(mgr->parser, line_buf, &event)) {
                                if(mgr->event_cb) {
                                    mgr->event_cb(&event, mgr->event_ctx);
                                }
                            }
                            line_pos = 0;
                        }
                    } else if(line_pos < LINE_BUF_SIZE - 1) {
                        line_buf[line_pos++] = rx_buf[i];
                    }
                }
            }
        }

        // Handle cycle timer
        if(flags & WorkerEvtCycle) {
            if(mgr->cycling_active) {
                // Check if pinned
                if(mgr->pin_until > 0 && furi_get_tick() < mgr->pin_until) {
                    continue;  // Still pinned, skip cycle
                }
                mgr->pin_until = 0;

                uart_tx(mgr, "stopscan");
                furi_delay_ms(200);  // Brief delay for Marauder to process

                mgr->current_mode = next_enabled_mode(mgr, mgr->current_mode);
                uart_tx(mgr, sniff_commands[mgr->current_mode]);
            }
        }

health_check:
        // Health check (runs on timeout or after processing events)
        if(mgr->cycling_active && mgr->last_rx_tick > 0) {
            uint32_t elapsed = furi_get_tick() - mgr->last_rx_tick;
            if(elapsed > HEALTH_TIMEOUT_MS) {
                if(mgr->health != UartHealthError) {
                    mgr->health = UartHealthChecking;
                    mgr->retry_count++;

                    // Try to recover
                    uart_tx(mgr, "stopscan");
                    furi_delay_ms(200);
                    uart_tx(mgr, sniff_commands[mgr->current_mode]);

                    if(mgr->retry_count >= 3) {
                        mgr->health = UartHealthError;
                        // Log connection lost event
                        if(mgr->event_cb) {
                            GuardianEvent evt = {0};
                            evt.type = EventTypeConnectionLost;
                            mgr->event_cb(&evt, mgr->event_ctx);
                        }
                    }
                }
            }
        }
    }

    return 0;
}

// ─── Public API ───

UartManager* uart_manager_alloc(void) {
    UartManager* mgr = malloc(sizeof(UartManager));
    memset(mgr, 0, sizeof(UartManager));

    mgr->rx_stream = furi_stream_buffer_alloc(RX_BUF_SIZE, 1);
    mgr->parser = marauder_parser_alloc();
    mgr->cycle_timer = furi_timer_alloc(cycle_timer_callback, FuriTimerTypePeriodic, mgr);

    // Default: probes enabled
    mgr->modes_enabled[SniffModeProbe] = true;

    return mgr;
}

void uart_manager_free(UartManager* mgr) {
    furi_timer_free(mgr->cycle_timer);
    marauder_parser_free(mgr->parser);
    furi_stream_buffer_free(mgr->rx_stream);
    free(mgr);
}

void uart_manager_set_event_callback(UartManager* mgr, UartEventCallback cb, void* ctx) {
    mgr->event_cb = cb;
    mgr->event_ctx = ctx;
}

void uart_manager_set_honeypot_ssid(UartManager* mgr, const char* ssid) {
    marauder_parser_set_honeypot_ssid(mgr->parser, ssid);
}

void uart_manager_start(UartManager* mgr) {
    // Power on ESP32 via OTG
    if(!furi_hal_power_is_otg_enabled()) {
        furi_hal_power_enable_otg();
    }
    furi_delay_ms(1000);  // Wait for ESP32 boot

    // Init UART
    mgr->serial = furi_hal_serial_control_acquire(FuriHalSerialIdUsart);
    furi_hal_serial_init(mgr->serial, UART_BAUD);

    // Start worker thread
    mgr->worker_thread = furi_thread_alloc_ex("GuardianUart", 2048, uart_worker, mgr);
    furi_thread_start(mgr->worker_thread);

    // Start RX
    furi_hal_serial_async_rx_start(mgr->serial, uart_rx_callback, mgr, false);

    // Reset Marauder state
    uart_tx(mgr, "stopscan");
    furi_delay_ms(500);

    mgr->last_rx_tick = furi_get_tick();
}

void uart_manager_stop(UartManager* mgr) {
    // Stop cycling
    furi_timer_stop(mgr->cycle_timer);
    mgr->cycling_active = false;

    // Send stop command
    uart_tx(mgr, "stopscan");
    furi_delay_ms(200);

    // Stop worker
    furi_thread_flags_set(furi_thread_get_id(mgr->worker_thread), WorkerEvtStop);
    furi_thread_join(mgr->worker_thread);
    furi_thread_free(mgr->worker_thread);

    // Stop RX and deinit UART
    furi_hal_serial_async_rx_stop(mgr->serial);
    furi_hal_serial_deinit(mgr->serial);
    furi_hal_serial_control_release(mgr->serial);

    // Power off
    if(furi_hal_power_is_otg_enabled()) {
        furi_hal_power_disable_otg();
    }
}

void uart_manager_send_command(UartManager* mgr, const char* cmd) {
    uart_tx(mgr, cmd);
    furi_delay_ms(200);  // Brief delay for ack
}

void uart_manager_configure_cycling(UartManager* mgr,
                                     bool sniff_probes, bool sniff_deauths,
                                     bool sniff_beacons, bool detect_pwnagotchi) {
    mgr->modes_enabled[SniffModeProbe] = sniff_probes;
    mgr->modes_enabled[SniffModeDeauth] = sniff_deauths;
    mgr->modes_enabled[SniffModeBeacon] = sniff_beacons;
    mgr->modes_enabled[SniffModePwnagotchi] = detect_pwnagotchi;
}

void uart_manager_start_cycling(UartManager* mgr) {
    mgr->current_mode = next_enabled_mode(mgr, SniffModeCount - 1);  // Start with first enabled
    uart_tx(mgr, sniff_commands[mgr->current_mode]);

    mgr->cycling_active = true;
    furi_timer_start(mgr->cycle_timer, CYCLE_INTERVAL_MS);
}

void uart_manager_pin_mode(UartManager* mgr, uint32_t duration_ms) {
    mgr->pin_until = furi_get_tick() + duration_ms;
}

UartHealthStatus uart_manager_get_health(UartManager* mgr) {
    return mgr->health;
}
```

- [ ] **Step 3: Build with ufbt**

```bash
cd guardian_shield && ufbt
```

Expected: Compiles.

- [ ] **Step 4: Commit**

```bash
git add uart/
git commit -m "feat: UART manager with command queue, sniff cycling, and health monitoring"
```

---

## Task 9: Scene — Main Menu (Wire Up Navigation)

**Files:**
- Modify: `guardian_shield/guardian_shield.h` — add forward declarations for all scenes, add view modules to app struct
- Modify: `guardian_shield/guardian_shield.c` — wire up all scenes in SceneManager, add custom event handling
- Create: `guardian_shield/scenes/scene_main_menu.c`

- [ ] **Step 1: Update `guardian_shield.h`**

Add all scene handler declarations, all view module includes, and expand the app struct with all the module pointers (UART manager, alert engine, event logger, mac tracker, etc.).

Key additions to the app struct:
```c
// Forward declarations
typedef struct UartManager UartManager;
typedef struct AlertEngine AlertEngine;
typedef struct EventLogger EventLogger;
typedef struct MacTracker MacTracker;

struct GuardianApp {
    // ... existing ...

    // View modules
    VariableItemList* variable_item_list;
    TextInput* text_input;
    ByteInput* byte_input;
    TextBox* text_box;
    View* dashboard_view;

    // Modules
    UartManager* uart_manager;
    AlertEngine* alert_engine;
    EventLogger* event_logger;
    MacTracker* mac_tracker;
    Whitelist whitelist;

    // Runtime state
    bool monitoring_active;
    uint32_t session_start_tick;
    uint32_t event_count;
    uint32_t unique_mac_count;

    // Text input buffers
    char text_input_buf[64];
    uint8_t byte_input_buf[6];
};
```

- [ ] **Step 2: Extract `scene_main_menu.c`**

Move the main menu scene code from `guardian_shield.c` into its own file at `guardian_shield/scenes/scene_main_menu.c`. Add proper navigation: selecting "Start Monitoring" transitions to the Dashboard scene, etc.

```c
// guardian_shield/scenes/scene_main_menu.c
#include "../guardian_shield.h"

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
```

- [ ] **Step 3: Update `guardian_shield.c`**

Rewrite the entry point to:
- Allocate all modules (uart_manager, alert_engine, event_logger, mac_tracker)
- Register all view modules with the ViewDispatcher
- Set up the SceneManager with all scene handlers (stub handlers for unimplemented scenes that just show "Coming soon" in a popup or switch back)
- Load config on startup
- Free everything on exit

- [ ] **Step 4: Build and test on-device**

```bash
cd guardian_shield && ufbt launch
```

Expected: App launches, main menu shows 5 items. Selecting items navigates to stub scenes. Back button returns to menu. Exiting is clean.

- [ ] **Step 5: Commit**

```bash
git add scenes/scene_main_menu.c guardian_shield.h guardian_shield.c
git commit -m "feat: main menu with navigation to all scenes"
```

---

## Task 10: Scene — Dashboard (Live Monitoring)

**Files:**
- Create: `guardian_shield/scenes/scene_dashboard.c`

This is the core screen — shows live events, threat gauge, and status bar.

- [ ] **Step 1: Write `scene_dashboard.c`**

Implement the custom View with:
- Dashboard model struct: recent events array (last 20), threat score, stats, selected index, health status
- Draw callback: top bar (status + threat gauge), stats line, scrollable event feed with severity prefixes, bottom status bar
- Input callback: Up/Down scrolls, OK drills into detail, Back stops monitoring
- On enter: start UART manager, configure cycling, start event logger, set event callback
- On exit: stop UART manager, end session, cleanup
- Event callback (from UART worker thread): runs mac_tracker_update → threat_scorer_score → whitelist check → alert_engine_fire → event_logger_log → update dashboard model

Key implementation detail: the event callback runs on the UART worker thread. Use `furi_thread_flags_set` to signal the main thread to update the View model, or update the model directly with `with_view_model` (which is thread-safe with `ViewModelTypeLocking`).

- [ ] **Step 2: Build and test with hardware**

```bash
cd guardian_shield && ufbt launch
```

Expected: Selecting "Start Monitoring" shows the dashboard. The Flipper's LED on the WiFi dev board should light up (OTG power). If Marauder is flashed and there's WiFi activity, events should appear on screen.

Test with no WiFi board attached: app should show `ESP:ERR` in the status bar after 30 seconds.

- [ ] **Step 3: Commit**

```bash
git add scenes/scene_dashboard.c
git commit -m "feat: live monitoring dashboard with event feed and threat gauge"
```

---

## Task 11: Scene — Alert Config

**Files:**
- Create: `guardian_shield/scenes/scene_alert_config.c`

- [ ] **Step 1: Write `scene_alert_config.c`**

Use `VariableItemList` with 4 items (Screen, LED, Vibration, Speaker). Each item shows the channel name on the left and `ON | THRESHOLD` on the right. Left/Right changes the value. Cycle through: OFF, LOW, MEDIUM, HIGH, CRITICAL. Save config on every change.

- [ ] **Step 2: Build and test on-device**

```bash
cd guardian_shield && ufbt launch
```

Expected: Alert Settings screen shows 4 rows. Left/Right cycles thresholds. Changes survive app restart (check by exiting and re-opening).

- [ ] **Step 3: Commit**

```bash
git add scenes/scene_alert_config.c
git commit -m "feat: alert settings screen with per-channel threshold config"
```

---

## Task 12: Scene — Honeypot Config

**Files:**
- Create: `guardian_shield/scenes/scene_honeypot_config.c`

- [ ] **Step 1: Write `scene_honeypot_config.c`**

Use `VariableItemList` for toggles (Broadcast, Sniff Probes, Sniff Deauths, Sniff Beacons, Detect Pwnagotchi). SSID Name item opens `TextInput` for editing. Save config on every change.

- [ ] **Step 2: Build and test on-device**

```bash
cd guardian_shield && ufbt launch
```

Expected: Honeypot Config screen shows all options. SSID Name opens keyboard for editing. Toggles work. Changes persist.

- [ ] **Step 3: Commit**

```bash
git add scenes/scene_honeypot_config.c
git commit -m "feat: honeypot config screen with SSID editing and sniff toggles"
```

---

## Task 13: Scene — Whitelist

**Files:**
- Create: `guardian_shield/scenes/scene_whitelist.c`

- [ ] **Step 1: Write `scene_whitelist.c`**

Use `Submenu` to list existing whitelisted MACs (showing `MAC - Label`). First item is "Add MAC...". Selecting "Add MAC" transitions to `ByteInput` for hex entry (6 bytes), then `TextInput` for label. Long-press OK on existing entry removes it. Save whitelist on every change.

- [ ] **Step 2: Build and test on-device**

```bash
cd guardian_shield && ufbt launch
```

Expected: Can add MACs via hex keyboard, assign labels, see them in the list, and remove them.

- [ ] **Step 3: Commit**

```bash
git add scenes/scene_whitelist.c
git commit -m "feat: whitelist management with hex MAC entry and labels"
```

---

## Task 14: Scene — Log Viewer

**Files:**
- Create: `guardian_shield/scenes/scene_log_viewer.c`

- [ ] **Step 1: Write `scene_log_viewer.c`**

Two sub-screens:
1. **Session list** (`Submenu`): Enumerate `.ndjson` files in the sessions directory. Show filenames (which are timestamps). Sorted newest first.
2. **Session detail** (`TextBox`): Read the last line of the selected file (which should be `SESSION_SUMMARY`). Parse and display: total events, unique MACs, duration, threat breakdown.

- [ ] **Step 2: Build and test on-device**

```bash
cd guardian_shield && ufbt launch
```

Expected: After running at least one monitoring session, View Logs shows the session. Selecting it shows the summary. Empty state shows "No sessions" or similar.

- [ ] **Step 3: Commit**

```bash
git add scenes/scene_log_viewer.c
git commit -m "feat: log viewer with session list and summary display"
```

---

## Task 15: Integration Testing & Polish

**Files:**
- Modify: various files for bug fixes found during testing

- [ ] **Step 1: Run all host-side tests**

```bash
cd guardian_shield/tests && make
```

Expected: All tests pass.

- [ ] **Step 2: Full build**

```bash
cd guardian_shield && ufbt
```

Expected: Clean compile with no warnings.

- [ ] **Step 3: End-to-end test on hardware**

With Marauder flashed on the ESP32 WiFi dev board:

1. Launch Guardian Shield
2. Verify main menu shows all 5 options
3. Configure honeypot SSID via Honeypot Config
4. Configure alert thresholds via Alert Settings
5. Start Monitoring — verify:
   - Dashboard appears with `ESP:OK` indicator
   - WiFi dev board LED indicates activity
   - Events appear as WiFi devices probe nearby
   - Threat gauge updates
   - LED blinks on MEDIUM+ events
   - Vibration fires on HIGH+ events
   - Speaker fires on CRITICAL events (test: run a deauth from another device if available)
6. Stop monitoring (Back button) — verify session saved
7. View Logs — verify session appears with correct summary
8. Add your phone's MAC to whitelist — verify it no longer triggers alerts
9. Exit app — verify clean shutdown (no crashes, OTG power off)

- [ ] **Step 4: Fix any issues found during testing**

Address bugs found during the end-to-end test. Common issues to watch for:
- UART parsing edge cases with specific Marauder firmware versions
- Memory leaks in scene transitions
- SD card write failures
- Speaker acquisition conflicts

- [ ] **Step 5: Final commit**

```bash
git add -A
git commit -m "fix: integration testing fixes and polish"
```

---

## Task 16: Flash Marauder to ESP32 (Setup Guide)

This task is a reference for getting Marauder onto the WiFi dev board. It only needs to be done once.

- [ ] **Step 1: Download Marauder firmware**

Get the latest release from `github.com/justcallmekoko/ESP32Marauder/releases`. For the official Flipper WiFi Dev Board (ESP32-S2), use the `_flipper_sd_serial` variant.

- [ ] **Step 2: Flash via web flasher or esptool**

Option A (easiest): Use the Marauder web flasher at `esp.huhn.me` — connect the ESP32 via USB while holding the BOOT button, select the firmware file, flash.

Option B: Use esptool:
```bash
pip install esptool
esptool.py --chip esp32s2 --port /dev/cu.usbmodem* write_flash 0x0 esp32_marauder_flipper.bin
```

- [ ] **Step 3: Verify Marauder works**

Connect via serial terminal at 115200 baud and type `help`. Should see the Marauder command list.

```bash
screen /dev/cu.usbmodem* 115200
# Type: help
# Expected: list of Marauder commands
# Exit: Ctrl-A, then K, then Y
```
