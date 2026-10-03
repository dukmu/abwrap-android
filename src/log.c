#define _GNU_SOURCE
#include "abwrap/log.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define ABW_LOG_ROTATE_BYTES (4u * 1024u * 1024u)
#define ABW_LOG_RATE_WINDOW_MS 1000

static FILE *log_fp;
static int log_fd = -1;
static char log_path[PATH_MAX];
static bool log_has_path;
static bool log_to_stderr;
static bool stderr_sealed;
static abw_log_level_t log_min = ABW_LOG_INFO;
static bool level_prefix;

/* Rate limiting: the tracee can drive log spam through repeated failures, so
 * suppress identical messages inside a short window instead of flushing the
 * same line thousands of times. */
#define ABW_LOG_RATE_SLOTS 32
static struct {
    unsigned code;
    int64_t last_ms;
    unsigned suppressed;
} rate_slots[ABW_LOG_RATE_SLOTS];
static unsigned rate_next;

static int64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static const char *level_name(abw_log_level_t level) {
    switch (level) {
        case ABW_LOG_ERROR: return "error";
        case ABW_LOG_WARN: return "warn";
        case ABW_LOG_INFO: return "info";
        case ABW_LOG_DEBUG: return "debug";
        default: return "?";
    }
}

static void rotate_if_needed(void) {
    if (log_fd < 0 || !log_has_path) return;
    struct stat st;
    if (fstat(log_fd, &st) != 0) return;
    if ((unsigned)st.st_size < ABW_LOG_ROTATE_BYTES) return;

    /* Keep exactly one previous generation; a single shared log must not grow
     * without bound on a device with a small data partition. */
    char prev[PATH_MAX];
    if (snprintf(prev, sizeof(prev), "%s.1", log_path) >= (int)sizeof(prev)) return;
    fclose(log_fp);
    log_fp = NULL;
    close(log_fd);
    log_fd = -1;
    rename(log_path, prev);
    log_fd = open(log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (log_fd < 0) return;
    log_fp = fdopen(log_fd, "a");
    if (!log_fp) {
        close(log_fd);
        log_fd = -1;
    }
}

static int open_log_file(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0) return -errno;
    log_fp = fdopen(fd, "a");
    if (!log_fp) {
        int e = errno;
        close(fd);
        return -e;
    }
    log_fd = fd;
    strncpy(log_path, path, sizeof(log_path) - 1);
    log_path[sizeof(log_path) - 1] = '\0';
    log_has_path = true;
    /* Buffered: DEBUG/INFO traffic must not turn into one write per line. */
    setvbuf(log_fp, NULL, _IOFBF, 32 * 1024);
    return 0;
}

static bool default_log_path(char out[PATH_MAX]) {
    const char *env = getenv("ABWRAP_LOG");
    if (env && *env) {
        if (strlen(env) >= PATH_MAX) return false;
        strcpy(out, env);
        return true;
    }
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp) tmp = "/tmp";
    if (snprintf(out, PATH_MAX, "%s/abwrap.log", tmp) >= PATH_MAX) return false;
    return true;
}

int abw_log_init(const char *path, abw_log_level_t level) {
    log_min = level;
    if (path && (!strcmp(path, "-") || !strcmp(path, "stderr"))) {
        log_to_stderr = true;
        return 0;
    }
    char resolved[PATH_MAX];
    if (path && *path) {
        if (strlen(path) >= PATH_MAX) return -ENAMETOOLONG;
        strcpy(resolved, path);
    } else if (!default_log_path(resolved)) {
        return -ENAMETOOLONG;
    }
    int rc = open_log_file(resolved);
    if (rc != 0) {
        if (path && *path) return rc;
        /* Implicit sink unavailable: keep the process usable, lose only the
         * non-fatal records.  Fatal errors still reach stderr. */
        log_has_path = false;
        return 0;
    }
    return 0;
}

void abw_log_close(void) {
    if (log_fp) {
        fflush(log_fp);
        fclose(log_fp);
        log_fp = NULL;
    }
    log_fd = -1;
}

void abw_log_set_level(abw_log_level_t level) { log_min = level; }
abw_log_level_t abw_log_level(void) { return log_min; }
void abw_log_seal_stderr(void) { stderr_sealed = true; }
void abw_log_set_level_prefix(bool enabled) { level_prefix = enabled; }
const char *abw_log_path(void) { return log_has_path ? log_path : NULL; }

static bool rate_limited(unsigned code) {
    if (!code) return false;
    int64_t t = now_ms();
    unsigned slot = code % ABW_LOG_RATE_SLOTS;
    if (rate_slots[slot].code == code) {
        if (t - rate_slots[slot].last_ms < ABW_LOG_RATE_WINDOW_MS) {
            rate_slots[slot].suppressed++;
            return true;
        }
        unsigned dropped = rate_slots[slot].suppressed;
        rate_slots[slot].suppressed = 0;
        rate_slots[slot].last_ms = t;
        if (dropped) {
            /* Report the gap once so a reader knows lines were elided. */
            if (log_fp) fprintf(log_fp, "abwrap: [%u similar message(s) suppressed]\n", dropped);
        }
        return false;
    }
    if (rate_next < ABW_LOG_RATE_SLOTS) {
        rate_slots[rate_next].code = code;
        rate_slots[rate_next].last_ms = t;
        rate_slots[rate_next].suppressed = 0;
        rate_next++;
    } else {
        rate_slots[slot].code = code;
        rate_slots[slot].last_ms = t;
        rate_slots[slot].suppressed = 0;
    }
    return false;
}

static int syslog_prio(abw_log_level_t level) {
    switch (level) {
        case ABW_LOG_ERROR: return 3; /* LOG_ERR */
        case ABW_LOG_WARN: return 4;  /* LOG_WARNING */
        case ABW_LOG_INFO: return 6;  /* LOG_INFO */
        default: return 7;            /* LOG_DEBUG */
    }
}

static void emit(abw_log_level_t level, const char *fmt, va_list ap) {
    char body[2048];
    vsnprintf(body, sizeof(body), fmt, ap);
    const char *pfx = level_prefix ? "" : NULL;
    char pbuf[8];
    if (level_prefix) {
        snprintf(pbuf, sizeof(pbuf), "<%d>", syslog_prio(level));
        pfx = pbuf;
    }

    if (log_to_stderr) {
        fprintf(stderr, "%sabwrap%s: %s\n", pfx ? pfx : "",
                level == ABW_LOG_WARN ? " warning" : "", body);
        if (level <= ABW_LOG_WARN) fflush(stderr);
        return;
    }

    if (log_fp) {
        fprintf(log_fp, "%sabwrap[%s]: %s\n", pfx ? pfx : "", level_name(level), body);
        /* Errors and warnings are important enough to survive a crash. */
        if (level <= ABW_LOG_WARN) fflush(log_fp);
        rotate_if_needed();
    }

    /* Errors always reach fd 2: a caller that got a non-zero exit needs to see
     * why the sandbox failed, whether or not the tracee has started. Warnings
     * are only mirrored before the seal, because after that fd 2 belongs to the
     * sandboxed program. */
    if (level == ABW_LOG_ERROR || (level == ABW_LOG_WARN && !stderr_sealed)) {
        fprintf(stderr, "%sabwrap: %s%s\n", pfx ? pfx : "",
                level == ABW_LOG_WARN ? "warning: " : "", body);
        fflush(stderr);
    }
}

void abw_log(abw_log_level_t level, const char *fmt, ...) {
    if (level > log_min) return;
    va_list ap;
    va_start(ap, fmt);
    emit(level, fmt, ap);
    va_end(ap);
}

void abw_log_ratelimited(abw_log_level_t level, unsigned code, const char *fmt, ...) {
    if (level > log_min) return;
    if (rate_limited(code)) return;
    va_list ap;
    va_start(ap, fmt);
    emit(level, fmt, ap);
    va_end(ap);
}
