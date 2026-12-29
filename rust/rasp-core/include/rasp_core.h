#ifndef RASP_CORE_H
#define RASP_CORE_H

/* C ABI of the Rust RASP core (rust/rasp-core/src/ffi.rs). Shared by the iOS/macOS Swift
 * adapters and by desktop Dart through dart:ffi. All strings are UTF-8; every pointer
 * returned by the core is owned by the caller and released with rasp_string_free. */

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef _WIN32
#define RASP_EXPORT __declspec(dllimport)
#else
#define RASP_EXPORT __attribute__((visibility("default")))
#endif

/* Semantic version of the core; static storage, do not free. */
RASP_EXPORT const char *rasp_version(void);

/* Initialise with a JSON `RaspConfig`. Returns 0 on success, 1 on a parse error, 2 on null. */
RASP_EXPORT int32_t rasp_init(const char *config_json);

/* Run every check and return a JSON `ScanReport` (caller frees). Never unwinds. */
RASP_EXPORT char *rasp_scan(void);

/* Validate / normalise a JSON array of `ThreatEvent` (caller frees), or null on error. */
RASP_EXPORT char *rasp_normalize_events(const char *events_json);

/* Aptabase-ready flat string properties for one JSON `ThreatEvent` (caller frees). */
RASP_EXPORT char *rasp_event_properties(const char *event_json);

/* Time-drift anchor (wall-clock ms, monotonic ms) persisted by the host between launches. */
RASP_EXPORT void rasp_time_anchor_set(uint64_t wall_ms, uint64_t mono_ms);
RASP_EXPORT int64_t rasp_time_anchor_wall(void); /* -1 when unset */
RASP_EXPORT int64_t rasp_time_anchor_mono(void); /* -1 when unset */

/* Legacy struct form of the anchor used by desktop FFI. */
typedef struct rasp_anchor {
    int64_t wall_ms;  /* -1 when unset */
    int64_t mono_ms;  /* -1 when unset */
} rasp_anchor;
RASP_EXPORT rasp_anchor *rasp_time_anchor_get(void);
RASP_EXPORT void rasp_time_anchor_free(rasp_anchor *anchor);

/* Free a string returned by the core. */
RASP_EXPORT void rasp_string_free(char *s);

#ifdef __cplusplus
}
#endif

#endif /* RASP_CORE_H */
