# Guardian Shield v1 — Design Spec

**Flipper Zero FAP + ESP32 Marauder WiFi early warning system**

A personal "someone is scanning you" tripwire device. Deploy at a stationary location (coffee shop, hotel, co-working space), and the Flipper alerts you in real-time when someone probes, scans, or attacks nearby WiFi.

## Hardware

- **Flipper Zero** — Official firmware 1.4.x, hardware revision 12
- **WiFi Dev Board** — Official Flipper WiFi Dev Board (ESP32-S2), flashed with ESP32 Marauder firmware v0.13.x or later
- **Connection** — UART over GPIO header at 115200 baud (pins managed by `furi_hal_serial_init`)

## Approach

**Marauder-Driven**: The ESP32 runs stock Marauder firmware — we don't modify it. The FAP sends Marauder CLI commands over UART, parses the text output, scores threats, fires alerts, and logs everything to SD.

## Architecture

```
┌─────────────────────┐         UART 115200          ┌──────────────────────────────┐
│   ESP32-S2          │ ◄──────────────────────────► │   Flipper FAP                │
│   (Marauder FW)     │                              │   "Guardian Shield"          │
│                     │                              │                              │
│ - Broadcast SSID    │   Text commands/output       │ - UART Manager               │
│ - Sniff probes      │                              │ - Marauder Parser            │
│ - Sniff deauths     │                              │ - Threat Scorer              │
│ - Sniff beacons     │                              │ - Alert Engine               │
│ - Detect Pwnagotchi │                              │ - Event Logger               │
│                     │                              │ - Scene Manager (UI)         │
│                     │                              │ - Config/Whitelist Manager   │
└─────────────────────┘                              └──────────────────────────────┘
```

### Data Flow

1. FAP sends Marauder commands on startup (`ssid -a`, `sniffprobe`, `sniffdeauth`, etc.)
2. Marauder outputs text events over UART as they occur
3. UART Manager worker thread receives bytes into a stream buffer, assembles lines
4. Marauder Parser converts text lines into typed event structs
5. Threat Scorer assigns severity and numeric score (0-100) with modifiers
6. Alert Engine fires configured notifications (screen/LED/vibration/speaker)
7. Event Logger writes NDJSON to SD card

## Event Types & Classification

### Marauder Commands Used

| Command | Purpose |
|---------|---------|
| `ssid -a -n "<name>"` | Add honeypot SSID to broadcast list |
| `attack -t beacon -l` | Broadcast honeypot SSID as beacon |
| `sniffprobe` | Capture probe request frames |
| `sniffdeauth` | Capture deauthentication frames |
| `sniffbeacon` | Capture beacon frames (optional, noisy) |
| `sniffpwnagotchi` | Detect Pwnagotchi advertisement beacons |
| `stopscan` | Stop all active operations |

### Event Types & Base Severity

| Marauder Output | Parsed Type | Base Severity | Base Score | Rationale |
|-----------------|-------------|---------------|------------|-----------|
| `sniffbeacon` hit | `BEACON` | LOW | 10 | Normal WiFi noise |
| `sniffprobe` — broadcast (no SSID) | `PROBE_BROADCAST` | LOW | 10 | Phones probe for any network normally |
| `sniffprobe` — directed at honeypot SSID | `PROBE_DIRECTED` | MEDIUM | 35 | Device knows our fake SSID — suspicious |
| `sniffprobe` — rapid multi-SSID from one MAC (see PROBE_SCAN detection below) | `PROBE_SCAN` | HIGH | 60 | Active scanner tool behavior |
| `sniffdeauth` | `DEAUTH` | CRITICAL | 85 | Deauth frames are almost always an attack |
| `sniffpwnagotchi` | `PWNAGOTCHI` | CRITICAL | 85 | Automated WiFi attack device nearby |
| (internal) | `CONNECTION_LOST` | — | 0 | UART connection to ESP32 lost — logged but never scored or alerted |

### Score Modifiers

| Modifier | Condition | Effect |
|----------|-----------|--------|
| RSSI Proximity | > -30 dBm (~1m) | +30 |
| RSSI Proximity | -30 to -50 dBm (~1-5m) | +15 |
| RSSI Proximity | -50 to -70 dBm (~5-15m) | +0 |
| RSSI Proximity | < -70 dBm (far) | -10 |
| Repeat Count | 2-3 events from same MAC (5-min window) | +10 |
| Repeat Count | 4-7 events from same MAC | +20 |
| Repeat Count | 8+ events from same MAC | +30 |
| Cross-Type | Same MAC triggers multiple event types | +40 |
| Whitelist | MAC is in whitelist | Score forced to 0 |

**Final score** = base score + modifiers, clamped to 0-100.

### PROBE_SCAN Detection

`PROBE_SCAN` is a composite event derived by `mac_tracker.c`, not directly from a single Marauder output line. The algorithm:

1. `mac_tracker` maintains per-MAC state including a set of distinct SSIDs probed within a 10-second sliding window.
2. When a new `PROBE_BROADCAST` or `PROBE_DIRECTED` event arrives, add the probed SSID to that MAC's set. Broadcast probes with an empty SSID are excluded from the set (they don't indicate targeted scanning).
3. If a single MAC probes **6 or more distinct SSIDs within 10 seconds**, reclassify the event as `PROBE_SCAN` (HIGH).
   - Normal phones probe 2-4 remembered networks on wake — the 6-SSID threshold avoids false positives.
   - The 10-second window catches burst scanning behavior typical of tools like airodump-ng.
4. Once a MAC is flagged as `PROBE_SCAN`, all subsequent probe events from that MAC remain HIGH for the rest of the session (sticky flag).

This logic lives in `mac_tracker.c` and is called by `threat_scorer.c` before applying base scores.

### Marauder Output Parsing

Key line prefixes to match:

| Prefix | Fields to Extract |
|--------|-------------------|
| `Probe:` | `SSID:`, `SRC:`, `RSSI:` |
| `Deauth:` | `SRC:`, `DST:`, `RSSI:`, `Ch:` |
| `Beacon:` | `SSID:`, `BSSID:`, `RSSI:`, `Ch:` |
| `Pwnagotchi:` | name, `RSSI:`, `Ch:` |

Parser handles both single-line (`Probe: SSID: X SRC: Y RSSI: Z`) and potential multi-line formats by accumulating lines until a complete event is recognized.

## Alert System

### Channels

| Channel | Default Threshold | Behavior |
|---------|-------------------|----------|
| Screen | LOW (always on) | Event appears in dashboard feed, severity distinguished by text prefix and visual weight (see UI section) |
| LED | MEDIUM | RGB blinks: yellow = MED, orange = HIGH, red pulse = CRIT |
| Vibration | HIGH | Single buzz = HIGH, double buzz = CRIT |
| Speaker | CRITICAL | **Loud** ascending tone at max volume (1.0f). Unmistakable. |

Each channel is independently togglable (ON/OFF) and has a configurable severity threshold (LOW/MEDIUM/HIGH/CRITICAL). Settings persist to `config.json`.

### Speaker Implementation

Uses `furi_hal_speaker` directly for maximum volume control:
- Acquire speaker via `furi_hal_speaker_acquire(1000)` — if acquisition fails (another app holds it), fall back to `notification_message` with `sequence_audiovisual_alert`
- Frequency: 4-step ascending tone — 880 Hz, 1100 Hz, 1400 Hz, 1760 Hz — each held for 125ms (500ms total pattern)
- Volume: 1.0f (maximum)
- Pattern repeats 3 times for CRITICAL events (1.5s total)
- Release speaker via `furi_hal_speaker_release()` after pattern completes

## UI Screens

All screens use the Flipper's built-in SceneManager + ViewDispatcher pattern.

### Screen 1: Main Menu (Submenu)
- Start Monitoring
- Alert Settings
- Honeypot Config
- Whitelist
- View Logs

### Screen 2: Live Dashboard (Custom View)
- **Top bar**: Monitoring status + threat score gauge (0-100, visual bar)
- **Stats line**: Unique sources count, total events, session duration
- **Event feed**: Scrollable list of recent events, severity shown via monochrome visual weight:
  - CRITICAL: inverted text block (white-on-black), prefix `▲▲`
  - HIGH: bold (FontPrimary) with prefix `▲ `
  - MEDIUM: normal (FontSecondary) with prefix `△ `
  - LOW: light (FontSecondary) with prefix `· `
  - Format: `▲ HIGH Deauth A4:83:E7 -38dB 2s`
  - Shows: severity prefix, type, source MAC (last 3 octets), RSSI, time ago
- **Bottom bar**: Radio status, SD status, control hints
- **Controls**: OK = drill into event detail, Back = stop monitoring

### Screen 3: Alert Settings (VariableItemList)
- One row per channel (Screen, LED, Vibration, Speaker)
- Left/Right toggles ON/OFF and cycles threshold
- Changes saved immediately to config

### Screen 4: Honeypot Config (VariableItemList)
- SSID Name — opens TextInput for editing (default: "NETGEAR_5G_Guest")
- Broadcast — ON/OFF
- Sniff Probes — ON/OFF (default: ON)
- Sniff Deauths — ON/OFF (default: ON)
- Sniff Beacons — ON/OFF (default: OFF, too noisy)
- Detect Pwnagotchi — ON/OFF (default: ON)

### Screen 5: Whitelist (Submenu + ByteInput)
- List of whitelisted MACs with labels
- "Add MAC" option opens ByteInput (hex-entry keyboard, 6 bytes)
- After entering MAC, TextInput for optional label
- Delete with long-press OK on existing entry
- Future enhancement: "Add from scan" — whitelist a MAC directly from the dashboard's event feed

### Screen 6: Log Viewer (Submenu → TextBox)
- **Session list** (Submenu): lists past sessions by date/time, sorted newest first
- **Session detail** (TextBox): shows event summary computed at session close:
  - Total events, unique MACs, duration
  - Threat breakdown: CRIT/HIGH/MED/LOW counts
  - Top threat source MAC and max score
- Summary is written as the last line of the NDJSON file when a session ends (type: `SESSION_SUMMARY`), so no on-the-fly parsing is needed

## Logging

### SD Card Layout

```
/ext/apps_data/guardian_shield/
├── config.json
├── whitelist.json
└── sessions/
    ├── 2026-03-17_143200.ndjson
    └── 2026-03-17_183045.ndjson
```

### NDJSON Event Format

One JSON object per line:

```json
{
  "id": "evt_001",
  "ts": "2026-03-17T14:32:15",
  "type": "PROBE_DIRECTED",
  "severity": "MEDIUM",
  "score": 52,
  "src_mac": "A4:83:E7:xx:xx:xx",
  "rssi": -42,
  "details": {
    "ssid": "NETGEAR_5G_Guest",
    "channel": 6
  },
  "raw": "Probe: SSID: NETGEAR_5G_Guest SRC: A4:83:E7:xx:xx:xx RSSI: -42"
}
```

- `id`: Sequential event ID within session
- `ts`: ISO 8601 timestamp, second precision, local time with no timezone suffix (e.g., `"2026-03-17T14:32:15"`). Derived from Flipper RTC via `furi_hal_rtc_get_datetime()`. Sub-second precision is not available from the RTC and not worth the complexity.
- `type`: Parsed event type enum
- `severity`: Human-readable severity level
- `score`: Numeric threat score (0-100) after modifiers
- `src_mac`: Source MAC address
- `rssi`: Signal strength in dBm
- `details`: Event-type-specific fields
- `raw`: Original Marauder output line for debugging

### Config File Format

```json
{
  "honeypot": {
    "ssid": "NETGEAR_5G_Guest",
    "broadcast": true,
    "sniff_probes": true,
    "sniff_deauths": true,
    "sniff_beacons": false,
    "detect_pwnagotchi": true
  },
  "alerts": {
    "screen":    { "enabled": true,  "threshold": "LOW" },
    "led":       { "enabled": true,  "threshold": "MEDIUM" },
    "vibration": { "enabled": true,  "threshold": "HIGH" },
    "speaker":   { "enabled": true,  "threshold": "CRITICAL" }
  }
}
```

### Whitelist File Format

```json
{
  "macs": [
    { "mac": "AA:BB:CC:DD:EE:FF", "label": "My iPhone" },
    { "mac": "11:22:33:44:55:66", "label": "Work Laptop" }
  ]
}
```

## Source Structure

```
guardian_shield/
├── application.fam              # App manifest (GPIO category, 8KB stack)
├── guardian_shield.h            # Shared types, enums, app struct
├── guardian_shield.c            # Entry point, app lifecycle
├── scenes/
│   ├── scene_main_menu.c        # Main menu (Submenu)
│   ├── scene_dashboard.c        # Live monitoring (custom View)
│   ├── scene_alert_config.c     # Alert settings (VariableItemList)
│   ├── scene_honeypot_config.c  # Honeypot settings (VariableItemList)
│   ├── scene_whitelist.c        # MAC whitelist (Submenu + TextInput)
│   └── scene_log_viewer.c       # Browse past sessions (TextBox)
├── uart/
│   ├── uart_manager.c           # Serial init, TX, RX worker thread
│   └── marauder_parser.c        # Line parser → event structs
├── engine/
│   ├── threat_scorer.c          # Scoring logic + modifiers
│   ├── alert_engine.c           # Notification dispatch per channel
│   └── mac_tracker.c            # Per-MAC state (counts, timestamps, correlation)
├── logging/
│   ├── event_logger.c           # NDJSON writer to SD
│   └── session_manager.c        # Session lifecycle, filename generation
├── config/
│   ├── config_manager.c         # Load/save config.json
│   └── whitelist_manager.c      # Load/save/check whitelist.json
└── icons/
    └── shield_10px.png          # App icon (10x10 1-bit)
```

~15 source files. Each module has one responsibility. Header files follow the same layout (e.g., `uart/uart_manager.h`, `engine/threat_scorer.h`, etc.).

### Key Types & Module Interfaces

```c
// ─── guardian_shield.h ─── Core types shared across all modules ───

typedef enum {
    EventTypeBeacon,
    EventTypeProbeBroadcast,
    EventTypeProbeDirected,
    EventTypeProbeScan,       // Composite, derived by mac_tracker
    EventTypeDeauth,
    EventTypePwnagotchi,
    EventTypeConnectionLost,  // Internal
    EventTypeSessionSummary,  // Written at session close
} GuardianEventType;

typedef enum {
    SeverityLow,
    SeverityMedium,
    SeverityHigh,
    SeverityCritical,
} GuardianSeverity;

typedef struct {
    uint32_t id;
    GuardianEventType type;
    GuardianSeverity severity;
    uint8_t score;              // 0-100
    uint8_t src_mac[6];
    int8_t rssi;
    uint32_t timestamp;         // RTC epoch seconds
    char ssid[33];              // For probe/beacon events
    uint8_t channel;
    uint8_t dst_mac[6];         // For deauth events
    char raw[128];              // Original Marauder output
} GuardianEvent;

// ─── uart/uart_manager.h ───
UartManager* uart_manager_alloc(void);
void uart_manager_free(UartManager* mgr);
void uart_manager_start(UartManager* mgr);
void uart_manager_stop(UartManager* mgr);
void uart_manager_send_command(UartManager* mgr, const char* cmd);
// Callback set by app: called on worker thread when a complete event is parsed
typedef void (*UartEventCallback)(GuardianEvent* event, void* context);
void uart_manager_set_event_callback(UartManager* mgr, UartEventCallback cb, void* ctx);

// ─── uart/marauder_parser.h ───
MarauderParser* marauder_parser_alloc(void);
void marauder_parser_free(MarauderParser* parser);
// Feed a line of text. Returns true + fills event if a complete event was parsed.
bool marauder_parser_feed_line(MarauderParser* parser, const char* line, GuardianEvent* out);

// ─── engine/threat_scorer.h ───
void threat_scorer_score(GuardianEvent* event, MacTracker* tracker);

// ─── engine/alert_engine.h ───
void alert_engine_fire(AlertEngine* engine, const GuardianEvent* event, const AlertConfig* config);

// ─── engine/mac_tracker.h ───
MacTracker* mac_tracker_alloc(void);
void mac_tracker_free(MacTracker* tracker);
void mac_tracker_update(MacTracker* tracker, GuardianEvent* event);
bool mac_tracker_is_whitelisted(MacTracker* tracker, const uint8_t mac[6]);

// ─── logging/event_logger.h ───
EventLogger* event_logger_alloc(Storage* storage);
void event_logger_free(EventLogger* logger);
bool event_logger_start_session(EventLogger* logger);
void event_logger_log_event(EventLogger* logger, const GuardianEvent* event);
void event_logger_end_session(EventLogger* logger);  // Writes SESSION_SUMMARY line
```

### Application Manifest

```python
# application.fam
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

## Key Implementation Details

### UART Communication

- Serial channel: `FuriHalSerialIdUsart`
- Baud rate: 115200
- Must enable OTG 5V power via `furi_hal_power_enable_otg()` to power the WiFi dev board
- Worker thread uses `FuriStreamBuffer` for ISR-safe RX data transfer
- Lines accumulated in a buffer, parsed on newline

### Marauder Command Sequencing

Marauder processes one command at a time over its serial CLI. Commands must be sent sequentially with acknowledgment handling:

1. **Send a command** (newline-terminated).
2. **Wait for acknowledgment** — read lines until a known ack pattern is received or a 2-second timeout expires.
3. **Then send the next command.**

Known acknowledgment patterns:
- `ssid -a -n "..."` → ack line contains the SSID name echoed back
- `attack -t beacon -l` → ack line contains `Beacon` or `Starting`
- `sniffprobe` / `sniffdeauth` / `sniffbeacon` / `sniffpwnagotchi` → ack line contains `Sniffing` or similar start confirmation
- `stopscan` → ack line contains `Stopping` or `Stopped`
- Errors → line contains `not found` or `Error`

The UART Manager implements a simple command queue: commands are enqueued, and the worker thread sends them one at a time, waiting for ack or timeout between each. After all startup commands are sent, the worker thread switches to continuous event parsing mode.

### Marauder Concurrent Command Limitations

Marauder cannot run all sniff commands simultaneously. Starting a new sniff command typically stops the previous one. The FAP uses **time-multiplexed cycling** to monitor multiple event types:

1. **Primary mode**: `sniffprobe` runs as the default — it catches the most useful data (probe requests reveal who is scanning).
2. **Cycle interval**: Every 30 seconds, the FAP sends `stopscan`, then starts the next enabled sniff mode in rotation:
   - `sniffprobe` (30s) → `sniffdeauth` (30s) → `sniffpwnagotchi` (30s) → repeat
   - `sniffbeacon` included in rotation only if enabled (default: off)
3. **Honeypot broadcast**: `ssid -a` + `attack -t beacon -l` runs briefly at startup to seed the area with the honeypot SSID, then stops before sniffing begins. Devices that cached the SSID may later send directed probes for it, which `sniffprobe` will capture (it captures all probe requests regardless of Marauder's SSID list).
4. **Interrupt on CRITICAL**: If a CRITICAL event is detected (deauth, pwnagotchi), the FAP pins the current sniff mode (doesn't cycle away) for 2 minutes to capture more data about the active threat.

The cycle timer and command queue live in `uart_manager.c`.

### Startup Sequence

1. Load config from SD (or create defaults)
2. Load whitelist from SD
3. Enable GPIO 5V OTG power
4. Initialize UART at 115200
5. Start RX worker thread
6. Wait 1 second for ESP32 to boot and Marauder to initialize
7. Send `stopscan` to reset Marauder state (wait for ack)
8. Enqueue Marauder commands based on config (sent sequentially with ack handling):
   - `ssid -a -n "NETGEAR_5G_Guest"` (if broadcast enabled)
   - `attack -t beacon -l` (if broadcast enabled, runs briefly then stopped)
   - `stopscan` (clear broadcast before sniffing)
   - First sniff command in rotation (typically `sniffprobe`)
9. Create new session log file
10. Switch to Dashboard scene
11. Start cycle timer for sniff mode rotation

### Connection Health Monitoring

The UART Manager monitors connection health:
- **Heartbeat**: If no data is received from Marauder for 30 seconds during an active sniff, the connection is considered lost.
- **Dashboard indicator**: Bottom bar shows `ESP:OK` (receiving data), `ESP:---` (no data, checking), or `ESP:ERR` (connection lost).
- **Recovery**: On connection loss, the FAP attempts to re-send `stopscan` followed by the current sniff command. If 3 consecutive retries fail, an on-screen alert tells the user to check the WiFi board connection.
- **Disconnection events** are logged to the session file as type `CONNECTION_LOST`.

### Shutdown Sequence

1. Send `stopscan` to Marauder
2. Close session log file
3. Stop RX worker thread
4. Deinit UART
5. Disable OTG power
6. Free all resources

### Memory Constraints

- Flipper has ~250KB RAM available to FAPs
- MAC tracker: hash map of up to 64 unique MACs. Each entry stores:
  - MAC address (6 bytes)
  - Total event count
  - Per-type event counts (which event types this MAC has triggered, for cross-type correlation)
  - Circular buffer of last 16 event timestamps (for 5-min sliding window and 10-sec PROBE_SCAN window)
  - Set of last 8 distinct probed SSIDs with timestamps (for PROBE_SCAN detection)
  - Sticky `is_scanner` flag
  - ~200 bytes per entry, ~12.5KB total for 64 entries
- Event feed on dashboard: last 20 events in memory (~2KB)
- Stream buffer: 1KB for UART RX
- UART worker thread stack: 2KB (allocated separately via `furi_thread_alloc_ex`)
- Main app stack size: 8KB in `application.fam` (headroom for SceneManager, JSON parsing, string formatting)

## Out of Scope for v1

- **PCAP capture on Flipper SD** — Marauder can save PCAPs to ESP32's own SD if available; wiring raw frames through UART is too bandwidth-intensive
- **BLE decoy honeypot** — future v2 using Flipper's nRF52832
- **NFC canary** — future v2
- **Sub-GHz bait** — future v2
- **PWA dashboard** — separate project, will consume the NDJSON files
- **Claude API analysis** — separate project, will consume the NDJSON files
- **Evil Portal** — requires HTML upload workflow; not needed for detection-only use case
- **OUI vendor lookup** — would require a large database on SD; deferred to PWA

## Build & Deploy

1. Install `ufbt`: `pip install ufbt`
2. Update SDK: `ufbt update --channel=release`
3. Build: `ufbt` (produces `dist/guardian_shield.fap`)
4. Deploy: `ufbt launch` (builds and installs to connected Flipper)
5. Flash Marauder to ESP32-S2 WiFi dev board (separate step, one-time)
