#define _GNU_SOURCE
#include "abwrap/util.h"
#include "abwrap/log.h"

#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* Cleanup registry                                                     */
/* ------------------------------------------------------------------ */

#define ABW_MAX_CLEANUPS 16

static struct {
    abw_cleanup_fn fn;
    void *arg;
} cleanups[ABW_MAX_CLEANUPS];
static size_t cleanup_count;
static bool cleanup_running;
static volatile sig_atomic_t shutdown_signo;
static bool handlers_installed;

int abw_cleanup_push(abw_cleanup_fn fn, void *arg) {
    if (cleanup_count >= ABW_MAX_CLEANUPS) return -E2BIG;
    cleanups[cleanup_count].fn = fn;
    cleanups[cleanup_count].arg = arg;
    cleanup_count++;
    return 0;
}

void abw_cleanup_run(void) {
    if (cleanup_running) return;
    cleanup_running = true;
    while (cleanup_count > 0) {
        cleanup_count--;
        abw_cleanup_fn fn = cleanups[cleanup_count].fn;
        void *arg = cleanups[cleanup_count].arg;
        cleanups[cleanup_count].fn = NULL;
        cleanups[cleanup_count].arg = NULL;
        if (fn) fn(arg);
    }
    cleanup_running = false;
}

int abw_shutdown_requested(void) { return (int)shutdown_signo; }

/* Exit code for a fatal error that is not caused by a signal.
 *
 * bwrap exits 1 for usage errors and setup failures (utils.c die() -> exit(1),
 * bubblewrap.c usage(EXIT_FAILURE, ...)). Callers that wrap bwrap check that,
 * so abwrap must not invent its own convention here. 128 is deliberately not
 * used: in shell convention that means "terminated by a signal", and reporting
 * it for a plain argument error is simply wrong. */
#define ABW_EXIT_FATAL 1

void abw_shutdown_reraise(void) {
    int signo = (int)shutdown_signo;
    if (signo <= 0) _exit(ABW_EXIT_FATAL);
    signal(signo, SIG_DFL);
    raise(signo);
    _exit(128 + signo);
}

static void shutdown_handler(int signo) {
    /* Keep the handler minimal: record the request and let the wait loop do
     * the teardown.  Doing filesystem work here can deadlock inside malloc. */
    shutdown_signo = signo;
}

void abw_cleanup_install_handlers(void) {
    if (handlers_installed) return;
    handlers_installed = true;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = shutdown_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* no SA_RESTART: waitpid must return EINTR */
    const int sigs[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT};
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); ++i)
        (void)sigaction(sigs[i], &sa, NULL);
}

/* ------------------------------------------------------------------ */
/* Fatal errors                                                         */
/* ------------------------------------------------------------------ */

void abw_exit_fatal(void) {
    abw_cleanup_run();
    abw_shutdown_reraise();
}

void abw_die(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char body[1024];
    vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);

    /* The logger owns the sink: it writes the record to the log file when one
     * is configured and always mirrors ABW_LOG_ERROR to fd 2. Printing here as
     * well duplicated every fatal message. */
    abw_log(ABW_LOG_ERROR, "%s", body);

    abw_cleanup_run();
    abw_shutdown_reraise();
}

/* ------------------------------------------------------------------ */
/* Path helpers                                                         */
/* ------------------------------------------------------------------ */

bool abw_path_prefix(const char *prefix, const char *path, const char **suffix_out) {
    size_t n = strlen(prefix);
    if (strcmp(prefix, "/") == 0) {
        if (path[0] != '/') return false;
        if (suffix_out) *suffix_out = path + 1;
        return true;
    }
    if (strncmp(prefix, path, n) != 0) return false;
    if (path[n] != '\0' && path[n] != '/') return false;
    if (suffix_out) {
        const char *s = path + n;
        if (*s == '/') s++;
        *suffix_out = s;
    }
    return true;
}

int abw_join_path(const char *a, const char *b, char *out, size_t out_sz) {
    int rc;
    if (!b || !*b) rc = snprintf(out, out_sz, "%s", a);
    else if (strcmp(a, "/") == 0) rc = snprintf(out, out_sz, "/%s", b[0] == '/' ? b + 1 : b);
    else rc = snprintf(out, out_sz, "%s/%s", a, b[0] == '/' ? b + 1 : b);
    return (rc < 0 || (size_t)rc >= out_sz) ? -ENAMETOOLONG : 0;
}

int abw_mkdir_p(const char *path, unsigned mode) {
    char tmp[4096];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return -ENAMETOOLONG;
    memcpy(tmp, path, len + 1);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -errno;
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -errno;
    return 0;
}

int abw_rm_rf(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return errno == ENOENT ? 0 : -errno;
    if (!S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode)) {
        return unlink(path) == 0 ? 0 : -errno;
    }
    DIR *d = opendir(path);
    if (!d) return -errno;
    struct dirent *de;
    int rc = 0;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char child[4096];
        if (snprintf(child, sizeof(child), "%s/%s", path, de->d_name) >= (int)sizeof(child)) {
            rc = -ENAMETOOLONG;
            break;
        }
        rc = abw_rm_rf(child);
        if (rc != 0) break;
    }
    closedir(d);
    if (rc == 0 && rmdir(path) != 0) rc = -errno;
    return rc;
}
