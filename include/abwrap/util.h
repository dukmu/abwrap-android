#pragma once

#include <stdbool.h>
#include <stddef.h>

void abw_die(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
/* Run registered cleanup and exit with the fatal-error status, without
 * printing anything. For callers that have already produced their own
 * diagnostic (e.g. a usage block). */
void abw_exit_fatal(void) __attribute__((noreturn));
int abw_mkdir_p(const char *path, unsigned mode);
int abw_rm_rf(const char *path);
bool abw_path_prefix(const char *prefix, const char *path, const char **suffix_out);
int abw_join_path(const char *a, const char *b, char *out, size_t out_sz);

/*
 * LIFO cleanup registry.
 *
 * Every resource the supervisor creates outside the tracee's view (session
 * directories, ephemeral backing, generated proc snapshots) is registered
 * here so that normal exit, fatal errors, and terminating signals all tear
 * the same set down.  Handlers must be idempotent: they can run from
 * abw_die(), from atexit(), and from the signal path.
 */
typedef void (*abw_cleanup_fn)(void *arg);

int abw_cleanup_push(abw_cleanup_fn fn, void *arg);
void abw_cleanup_run(void);

/* Install terminating-signal handlers that defer to abw_cleanup_run().
 * Returns the signal that requested shutdown, or 0. */
void abw_cleanup_install_handlers(void);
int abw_shutdown_requested(void);
/* Re-raise the pending signal with the default disposition after cleanup. */
void abw_shutdown_reraise(void) __attribute__((noreturn));
