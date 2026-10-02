#pragma once

#include <stdbool.h>

/*
 * Supervisor diagnostics.
 *
 * The supervisor and the sandboxed program are different trust domains and
 * must not share an output channel.  Everything abwrap wants to say therefore
 * goes through this module, which owns its own sink instead of writing to the
 * tracee's stderr.
 *
 * Levels: ERROR < WARN < INFO < DEBUG.  The default level is INFO.
 *
 * Sinks, in order of preference:
 *   1. an explicit path (`--log FILE`, or "stderr"/"-" for the old behavior);
 *   2. `$ABWRAP_LOG`;
 *   3. `$TMPDIR/abwrap.log` (a single shared, size-rotated file).
 *
 * stderr is only used before the tracee starts.  Once the tracee exists the
 * supervisor stops writing to fd 2 so its messages can never be mistaken for
 * program output.
 */

typedef enum {
    ABW_LOG_ERROR = 0,
    ABW_LOG_WARN = 1,
    ABW_LOG_INFO = 2,
    ABW_LOG_DEBUG = 3,
} abw_log_level_t;

/* Returns 0 on success, or a negative errno when an explicit path was
 * requested and could not be opened.  `path` may be NULL to use the default
 * resolution order. */
int abw_log_init(const char *path, abw_log_level_t level);
void abw_log_close(void);

void abw_log_set_level(abw_log_level_t level);
abw_log_level_t abw_log_level(void);

/* Stop mirroring non-fatal messages to stderr; called once the tracee is
 * about to run. */
void abw_log_seal_stderr(void);
/* bwrap --level-prefix: put <N> (syslog severity) in front of each record. */
void abw_log_set_level_prefix(bool enabled);
/* Current sink path, or NULL when logging goes to stderr or nowhere. */
const char *abw_log_path(void);

void abw_log(abw_log_level_t level, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

/* Same as abw_log but suppresses repeats of `code` for a short window, for
 * messages that a busy tracee can trigger thousands of times per second. */
void abw_log_ratelimited(abw_log_level_t level, unsigned code, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

#define abw_err(...)   abw_log(ABW_LOG_ERROR, __VA_ARGS__)
#define abw_warn(...)  abw_log(ABW_LOG_WARN, __VA_ARGS__)
#define abw_info(...)  abw_log(ABW_LOG_INFO, __VA_ARGS__)
#define abw_debug(...) abw_log(ABW_LOG_DEBUG, __VA_ARGS__)

#define abw_warn_once(...) abw_log_ratelimited(ABW_LOG_WARN, __LINE__, __VA_ARGS__)
#define abw_debug_once(...) abw_log_ratelimited(ABW_LOG_DEBUG, __LINE__, __VA_ARGS__)
