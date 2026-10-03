#define _GNU_SOURCE
#include "abwrap/cli.h"
#include "abwrap/log.h"
#include "abwrap/util.h"

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define ABW_VERSION "3.0.4"

/* Option name used in the usage line, taken from argv[0] like bwrap does, so
 * scripts that install abwrap under another name still see themselves. */
static const char *g_argv0 = "abwrap";

void abw_cli_usage(FILE *f) {
    fprintf(f,
        "usage: %s [OPTIONS...] [--] COMMAND [ARGS...]\n\n", g_argv0);
    fprintf(f,
        "abwrap " ABW_VERSION " - Android-compatible userspace filesystem sandbox\n\n"
        "Filesystem:\n"
        "  --ro-bind SRC DST       expose SRC at DST, deny mutations with EROFS\n"
        "  --ro-bind-try SRC DST   same, ignore missing SRC\n"
        "  --bind SRC DST          writable bind\n"
        "  --bind-try SRC DST      writable bind, ignore missing SRC\n"
        "  --dev-bind SRC DST      bwrap-compatible writable bind alias\n"
        "  --dev-bind-try SRC DST  same, ignore missing SRC\n"
        "  --bind-fd FD DST        bind the object FD refers to, writable\n"
        "  --ro-bind-fd FD DST     same, read-only\n"
        "  --tmpfs DST             ephemeral writable directory (disk-backed on Android)\n"
        "  --dir DST               ephemeral writable directory\n"
        "  --file FD DST           expose data read from FD as a read-only file\n"
        "  --bind-data FD DST      expose data read from FD as a writable file\n"
        "  --ro-bind-data FD DST   alias for --file\n"
        "  --perms OCTAL           permissions for the next --file/--bind-data/--tmpfs/--dir\n"
        "  --size BYTES            size for the next --tmpfs (accepted; not enforced here)\n"
        "  --remount-ro DST        make an already-bound DST read-only\n"
        "  --chmod OCTAL DST       set permissions of a synthetic DST\n"
        "  --symlink TARGET DST    synthetic symlink in the virtual root\n"
        "  --proc DST              hybrid virtual proc view at DST\n"
        "  --dev DST               expose host /dev read-only at DST\n"
        "  --android-base          add /system,/apex,/vendor,/product,/odm,/proc,/dev RO if present\n\n"
        "Process/environment:\n"
        "  --chdir DIR             virtual working directory\n"
        "  --clearenv              clear environment before exec\n"
        "  --setenv NAME VALUE     set environment variable\n"
        "  --unsetenv NAME         unset environment variable\n"
        "  --argv0 VALUE           override argv[0]\n"
        "  --args FD               read additional NUL-separated arguments from FD\n"
        "  --die-with-parent       SIGKILL child if the supervisor or its parent dies\n"
        "  --new-session           call setsid() in child\n"
        "  --preserve-fd FD        keep an inherited fd > 2 (default: close)\n\n"
        "Runtime:\n"
        "  --backend auto|seccomp|ptrace\n"
        "                         auto: selective seccomp+ptrace, fallback to ptrace\n"
        "  --state-dir DIR         session backing directory parent\n"
        "  --log FILE              supervisor log (default $ABWRAP_LOG or $TMPDIR/abwrap.log)\n"
        "  --level-prefix          prefix log lines with <level> (syslog style)\n"
        "  --info-fd FD            write a JSON summary to FD once the child exists\n"
        "  --json-status-fd FD     write JSON status events to FD\n"
        "  --block-fd FD           wait until FD is readable before exec\n"
        "  --seccomp FD            install an additional seccomp filter from FD\n"
        "  --verbose               log policy decisions (level=debug)\n"
        "  --quiet                 log errors only (level=error)\n"
        "  --version               print version\n"
        "  --help                  show this help\n\n"
        "Accepted for bwrap compatibility but not emulatable without kernel\n"
        "namespaces; these are skipped silently and reported only at debug level:\n"
        "  --unshare-* --share-net --uid --gid --hostname --cap-add --cap-drop\n"
        "  --userns --userns2 --pidns --sync-fd --lock-file --file-label\n"
        "  --exec-label --size --as-pid-1 --disable-userns\n"
        "  --userns-block-fd --mqueue --overlay --tmp-overlay\n"
        "  --ro-overlay --overlay-src --not-a-security-boundary\n");
}

/* Options bwrap implements through namespaces, mounts, SELinux or capabilities.
 * None of them has a userspace equivalent here, so they are accepted and
 * ignored so that callers can share one argument vector with bwrap. */
static bool silent_skip_noarg(const char *s) {
    return !strcmp(s, "--unshare-all") || !strcmp(s, "--unshare-user") ||
           !strcmp(s, "--unshare-user-try") ||
           !strcmp(s, "--unshare-pid") || !strcmp(s, "--unshare-ipc") ||
           !strcmp(s, "--unshare-uts") || !strcmp(s, "--unshare-cgroup") ||
           !strcmp(s, "--unshare-cgroup-try") || !strcmp(s, "--unshare-net") ||
           !strcmp(s, "--share-net") || !strcmp(s, "--disable-userns") ||
           !strcmp(s, "--assert-userns-disabled") || !strcmp(s, "--as-pid-1") ||
           !strcmp(s, "--not-a-security-boundary");
}

static bool silent_skip_arg(const char *s) {
    return !strcmp(s, "--cap-drop") || !strcmp(s, "--cap-add") ||
           !strcmp(s, "--uid") || !strcmp(s, "--gid") || !strcmp(s, "--hostname") ||
           !strcmp(s, "--userns") || !strcmp(s, "--userns2") || !strcmp(s, "--pidns") ||
           !strcmp(s, "--sync-fd") || !strcmp(s, "--lock-file") ||
           !strcmp(s, "--file-label") || !strcmp(s, "--exec-label") ||
           !strcmp(s, "--userns-block-fd") || !strcmp(s, "--mqueue") ||
           !strcmp(s, "--overlay-src") || !strcmp(s, "--overlay") ||
           !strcmp(s, "--tmp-overlay") || !strcmp(s, "--ro-overlay");
}

static void skip_note(const char *flag) {
    abw_debug("option %s accepted for bwrap compatibility; kernel namespace semantics are not emulated, skipping", flag);
}

static int parse_backend(const char *s, abw_backend_t *out) {
    if (!strcmp(s, "auto")) *out = ABW_BACKEND_AUTO;
    else if (!strcmp(s, "seccomp")) *out = ABW_BACKEND_SECCOMP_TRACE;
    else if (!strcmp(s, "ptrace")) *out = ABW_BACKEND_PTRACE;
    else return -EINVAL;
    return 0;
}

static int parse_fd(const char *s, int *out) {
    if (!s || !*s) return -EINVAL;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || !end || *end || v < 0 || v > INT_MAX) return -EINVAL;
    *out = (int)v;
    return 0;
}

static int parse_octal(const char *s, unsigned *out) {
    if (!s || !*s) return -EINVAL;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 8);
    if (errno != 0 || !end || *end || v < 0 || v > 07777) return -EINVAL;
    *out = (unsigned)v;
    return 0;
}

static int add_env_op(abw_options_t *o, abw_env_kind_t kind, char *name, char *value) {
    if (o->env_count >= ABW_MAX_ENV_OPS) return -E2BIG;
    o->env_ops[o->env_count].kind = kind;
    o->env_ops[o->env_count].name = name;
    o->env_ops[o->env_count].value = value;
    o->env_count++;
    return 0;
}

static abw_fs_op_t *add_fs_op(abw_options_t *o, abw_fs_op_kind_t kind) {
    if (o->fs_count >= ABW_MAX_FS_OPS) abw_die("too many filesystem operations");
    abw_fs_op_t *op = &o->fs_ops[o->fs_count++];
    memset(op, 0, sizeof(*op));
    op->kind = kind;
    op->fd = -1;
    return op;
}

static int add_data_fd(abw_options_t *o, int fd) {
    if (o->data_fd_count >= ABW_MAX_DATA_FDS) return -E2BIG;
    o->data_fds[o->data_fd_count++] = fd;
    return 0;
}

/* ------------------------------------------------------------------ */
/* --args FD expansion                                                  */
/* ------------------------------------------------------------------ */

#define ABW_ARGS_MAX_TOKENS 4096
#define ABW_ARGS_MAX_BYTES (8u * 1024u * 1024u)

typedef struct {
    char *data;
    size_t len;
} args_blob_t;

static args_blob_t args_blobs[ABW_MAX_DATA_FDS];
static size_t args_blob_count;

static int read_fd_all(int fd, char **out, size_t *out_len) {
    size_t cap = 4096, len = 0;
    char *buf = malloc(cap);
    if (!buf) return -ENOMEM;
    for (;;) {
        if (len == cap) {
            if (cap >= ABW_ARGS_MAX_BYTES) { free(buf); return -E2BIG; }
            size_t ncap = cap * 2;
            if (ncap > ABW_ARGS_MAX_BYTES) ncap = ABW_ARGS_MAX_BYTES;
            char *nb = realloc(buf, ncap);
            if (!nb) { free(buf); return -ENOMEM; }
            buf = nb;
            cap = ncap;
        }
        ssize_t n = read(fd, buf + len, cap - len);
        if (n == 0) break;
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            free(buf);
            return -e;
        }
        len += (size_t)n;
    }
    *out = buf;
    *out_len = len;
    return 0;
}

/* bwrap's --args FD parses NUL-separated arguments from FD "from multiple
 * sources": the tokens are spliced into the argument stream exactly where the
 * option appears, so they may themselves contain options and the command.
 * Implementing that literally means expanding argv before the real parse. */
static int expand_args_fds(int argc, char **argv, char ***out_argv, int *out_argc) {
    char **list = calloc((size_t)argc + ABW_ARGS_MAX_TOKENS, sizeof(char *));
    if (!list) return -ENOMEM;
    int n = 0;
    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--args") == 0 && i + 1 < argc) {
            int fd = -1;
            if (parse_fd(argv[i + 1], &fd) != 0) { free(list); return -EINVAL; }
            char *data = NULL;
            size_t len = 0;
            int rc = read_fd_all(fd, &data, &len);
            close(fd);
            if (rc != 0) { free(list); return rc; }
            if (args_blob_count >= ABW_MAX_DATA_FDS) { free(data); free(list); return -E2BIG; }
            args_blobs[args_blob_count].data = data;
            args_blobs[args_blob_count].len = len;
            args_blob_count++;
            size_t pos = 0;
            while (pos < len) {
                size_t end = pos;
                while (end < len && data[end] != '\0') end++;
                if (end > pos) {
                    if (n >= argc + ABW_ARGS_MAX_TOKENS) { free(list); return -E2BIG; }
                    list[n++] = data + pos;
                }
                pos = end + 1;
            }
            i++; /* consumed the FD argument */
            continue;
        }
        list[n++] = argv[i];
    }
    *out_argv = list;
    *out_argc = n;
    return 0;
}

const char *abw_options_effective_path(const abw_options_t *o) {
    const char *path = o->clearenv ? NULL : getenv("PATH");
    for (size_t i = 0; i < o->env_count; ++i) {
        if (strcmp(o->env_ops[i].name, "PATH")) continue;
        path = o->env_ops[i].kind == ABW_ENV_SET ? o->env_ops[i].value : NULL;
    }
    return path;
}

void abw_options_apply_env(const abw_options_t *o) {
    if (o->clearenv) {
#if defined(__GLIBC__) || defined(__BIONIC__) || defined(__ANDROID__)
        clearenv();
#else
        environ = NULL;
#endif
    }
    for (size_t i = 0; i < o->env_count; ++i) {
        const abw_env_op_t *e = &o->env_ops[i];
        if (e->kind == ABW_ENV_SET) {
            if (setenv(e->name, e->value, 1) != 0) _exit(126);
        } else {
            if (unsetenv(e->name) != 0) _exit(126);
        }
    }
}

/* Apply parsed operations to a policy. Separated from parsing so that the
 * policy (and therefore the session directory) is created only after every
 * option has been validated. */
static const char *op_kind_name(abw_fs_op_kind_t kind) {
    switch (kind) {
        case ABW_FS_BIND: return "bind";
        case ABW_FS_DATA: return "data";
        case ABW_FS_EPHEMERAL: return "tmpfs";
        case ABW_FS_SYMLINK: return "symlink";
        case ABW_FS_PROC: return "proc";
        case ABW_FS_DEV: return "dev";
        case ABW_FS_REMOUNT_RO: return "remount-ro";
        case ABW_FS_CHMOD: return "chmod";
    }
    return "?";
}

int abw_cli_apply_fs_ops(const abw_options_t *o, abw_policy_t *policy) {
    for (size_t i = 0; i < o->fs_count; ++i) {
        const abw_fs_op_t *op = &o->fs_ops[i];
        int rc = 0;
        switch (op->kind) {
            case ABW_FS_BIND:
                rc = abw_policy_add_bind(policy, op->src, op->dst, op->mode, op->try_only);
                break;
            case ABW_FS_DATA:
                rc = abw_policy_add_data(policy, op->fd, op->dst, op->mode,
                                         op->perms_set ? op->perms : (unsigned)(op->mode == ABW_MODE_RW ? 0644 : 0444));
                break;
            case ABW_FS_EPHEMERAL:
                rc = abw_policy_add_ephemeral_ex(policy, op->dst, op->src,
                                                 op->perms_set ? op->perms : 0);
                break;
            case ABW_FS_SYMLINK:
                rc = abw_policy_add_symlink(policy, op->src, op->dst);
                break;
            case ABW_FS_PROC:
                rc = abw_policy_add_proc(policy, op->dst);
                break;
            case ABW_FS_DEV:
                rc = abw_policy_add_bind(policy, "/dev", op->dst, ABW_MODE_RO, false);
                break;
            case ABW_FS_REMOUNT_RO:
                rc = abw_policy_remount_ro(policy, op->dst);
                break;
            case ABW_FS_CHMOD:
                rc = abw_policy_chmod(policy, op->dst, op->perms);
                break;
        }
        if (rc != 0) {
            if (op->kind == ABW_FS_BIND && op->try_only) continue;
            abw_die("%s %s%s%s: %s", op_kind_name(op->kind),
                    op->src ? op->src : "", op->src ? " -> " : "",
                    op->dst ? op->dst : "", strerror(-rc));
        }
    }
    return 0;
}

int abw_cli_parse(abw_options_t *o, int argc, char **argv) {
    if (argc > 0 && argv[0] && *argv[0]) {
        const char *slash = strrchr(argv[0], '/');
        g_argv0 = slash ? slash + 1 : argv[0];
    }
    memset(o, 0, sizeof(*o));
    o->backend = ABW_BACKEND_AUTO;
    o->info_fd = -1;
    o->json_status_fd = -1;
    o->block_fd = -1;
    o->args_fd = -1;
    o->seccomp_fd = -1;
    unsigned pending_perms = 0;
    bool pending_perms_set = false;
    /* --size has no userspace equivalent (disk-backed ephemeral storage), but
     * bwrap rejects a dangling one, so track it to fail the same way rather
     * than accepting a typo silently. */
    bool pending_size_set = false;

    char **xargv = NULL;
    int xargc = 0;
    int erc = expand_args_fds(argc, argv, &xargv, &xargc);
    if (erc != 0) abw_die("--args: cannot read arguments: %s", strerror(-erc));
    argc = xargc;
    argv = xargv;

    int cmd_index = -1;
    for (int i = 1; i < argc; ++i) {
        char *a = argv[i];
        if (!strcmp(a, "--")) {
            if (i + 1 >= argc) {
                abw_cli_usage(stderr);
                abw_exit_fatal();
            }
            cmd_index = i + 1;
            break;
        }
        if (a[0] != '-') { cmd_index = i; break; }
        if (!strcmp(a, "--help") || !strcmp(a, "-h")) { abw_cli_usage(stdout); return 1; }
        if (!strcmp(a, "--version")) { puts("abwrap " ABW_VERSION); return 1; }
        if (!strcmp(a, "--level-prefix")) { o->level_prefix = true; continue; }
        if (!strcmp(a, "--verbose")) { o->verbose = true; o->quiet = false; continue; }
        if (!strcmp(a, "--quiet")) { o->quiet = true; o->verbose = false; continue; }
        if (!strcmp(a, "--clearenv")) { o->clearenv = true; continue; }
        if (!strcmp(a, "--die-with-parent")) { o->die_with_parent = true; continue; }
        if (!strcmp(a, "--new-session")) { o->new_session = true; continue; }
        if (!strcmp(a, "--android-base")) { o->android_base = true; continue; }

        if (!strncmp(a, "--backend=", 10)) {
            if (parse_backend(a + 10, &o->backend) != 0) abw_die("invalid backend: %s", a + 10);
            continue;
        }
        if (!strcmp(a, "--backend")) {
            if (++i >= argc || parse_backend(argv[i], &o->backend) != 0) abw_die("--backend requires auto|seccomp|ptrace");
            continue;
        }
        if (!strcmp(a, "--state-dir")) { if (++i >= argc) abw_die("--state-dir takes an argument"); o->state_dir = argv[i]; continue; }
        if (!strcmp(a, "--chdir")) { if (++i >= argc) abw_die("--chdir takes one argument"); o->chdir = argv[i]; continue; }
        if (!strcmp(a, "--argv0")) { if (++i >= argc) abw_die("--argv0 takes one argument"); o->argv0 = argv[i]; continue; }
        if (!strcmp(a, "--log")) { if (++i >= argc) abw_die("--log takes an argument"); o->log_file = argv[i]; continue; }
        if (!strcmp(a, "--preserve-fd")) {
            if (++i >= argc) abw_die("--preserve-fd takes an argument");
            if (o->preserve_fd_count >= ABW_MAX_PRESERVE_FDS) abw_die("too many --preserve-fd");
            int fd = -1;
            if (parse_fd(argv[i], &fd) != 0) abw_die("bad --preserve-fd: %s", argv[i]);
            o->preserve_fds[o->preserve_fd_count++] = fd;
            continue;
        }
        if (!strcmp(a, "--setenv")) {
            if (i + 2 >= argc) abw_die("--setenv takes two arguments");
            char *name = argv[++i];
            char *value = argv[++i];
            if (add_env_op(o, ABW_ENV_SET, name, value) != 0) abw_die("too many env operations");
            continue;
        }
        if (!strcmp(a, "--unsetenv")) {
            if (++i >= argc) abw_die("--unsetenv takes an argument");
            if (add_env_op(o, ABW_ENV_UNSET, argv[i], NULL) != 0) abw_die("too many env operations");
            continue;
        }
        if (!strcmp(a, "--info-fd")) {
            if (++i >= argc || parse_fd(argv[i], &o->info_fd) != 0) abw_die("--info-fd takes an argument");
            continue;
        }
        if (!strcmp(a, "--json-status-fd")) {
            if (++i >= argc || parse_fd(argv[i], &o->json_status_fd) != 0) abw_die("--json-status-fd takes an argument");
            continue;
        }
        if (!strcmp(a, "--block-fd")) {
            if (++i >= argc || parse_fd(argv[i], &o->block_fd) != 0) abw_die("--block-fd takes an argument");
            continue;
        }
        if (!strcmp(a, "--args")) {
            /* Top-level --args was already expanded; a remaining one came from
             * the content of another --args FD. bwrap does not recurse, so
             * consume the descriptor and drop it. */
            if (++i >= argc) abw_die("--args takes an argument");
            continue;
        }
        if (!strcmp(a, "--seccomp") || !strcmp(a, "--add-seccomp-fd")) {
            if (++i >= argc || parse_fd(argv[i], &o->seccomp_fd) != 0) abw_die("%s takes an argument", a);
            continue;
        }
        if (!strcmp(a, "--perms")) {
            if (++i >= argc) abw_die("--perms takes an argument");
            if (parse_octal(argv[i], &pending_perms) != 0) abw_die("--perms takes an octal argument <= 07777");
            pending_perms_set = true;
            continue;
        }

        if (!strcmp(a, "--ro-bind") || !strcmp(a, "--ro-bind-try") ||
            !strcmp(a, "--bind") || !strcmp(a, "--bind-try") ||
            !strcmp(a, "--dev-bind") || !strcmp(a, "--dev-bind-try")) {
            bool ro = !strncmp(a, "--ro-", 5);
            bool try_only = strstr(a, "-try") != NULL;
            if (i + 2 >= argc) abw_die("%s takes two arguments", a);
            abw_fs_op_t *op = add_fs_op(o, ABW_FS_BIND);
            op->src = argv[++i];
            op->dst = argv[++i];
            op->mode = ro ? ABW_MODE_RO : ABW_MODE_RW;
            op->try_only = try_only;
            continue;
        }
        if (!strcmp(a, "--chmod")) {
            if (i + 2 >= argc) abw_die("--chmod takes two arguments");
            unsigned mode = 0;
            if (++i >= argc) abw_die("--chmod takes two arguments");
            if (parse_octal(argv[i], &mode) != 0) abw_die("--chmod takes an octal argument <= 07777");
            abw_fs_op_t *op = add_fs_op(o, ABW_FS_CHMOD);
            op->dst = argv[++i];
            op->perms = mode;
            op->perms_set = true;
            continue;
        }
        /* bwrap --bind-fd/--ro-bind-fd FD DEST: bind whatever the caller's
         * already-open fd refers to. bwrap resolves it via /proc/self/fd/N and
         * keeps the fd to close a TOCTOU window; here the policy is built
         * before the child is forked, so the fd is still open and
         * /proc/self/fd/N resolves to the real host path. That drops bwrap's
         * deleted-or-replaced-file guarantee, which is documented rather than
         * silently assumed. */
        if (!strcmp(a, "--bind-fd") || !strcmp(a, "--ro-bind-fd")) {
            if (i + 2 >= argc) abw_die("--bind-fd takes two arguments");
            int fd = -1;
            if (parse_fd(argv[i + 1], &fd) != 0) abw_die("Invalid fd: %s", argv[i + 1]);
            char *owned = NULL;
            if (asprintf(&owned, "/proc/self/fd/%d", fd) < 0) abw_die("out of memory");
            /* Wording matches bwrap. bwrap only validates that the argument
             * parses and discovers an unusable fd later; failing here is the
             * same text, just earlier. */
            if (access(owned, F_OK) != 0)
                abw_die("Invalid fd: %s", argv[i + 1]);
            abw_fs_op_t *op = add_fs_op(o, ABW_FS_BIND);
            op->src = owned;
            i += 2;                       /* consume FD and DEST */
            op->dst = argv[i];
            op->mode = strcmp(a, "--ro-bind-fd") ? ABW_MODE_RW : ABW_MODE_RO;
            continue;
        }
        if (!strcmp(a, "--tmpfs") || !strcmp(a, "--dir")) {
            if (++i >= argc) abw_die("%s takes an argument", a);
            pending_size_set = false;
            abw_fs_op_t *op = add_fs_op(o, ABW_FS_EPHEMERAL);
            op->dst = argv[i];
            op->src = a + 2; /* "tmpfs" or "dir" */
            op->perms = pending_perms;
            op->perms_set = pending_perms_set;
            pending_perms_set = false;
            continue;
        }
        if (!strcmp(a, "--file") || !strcmp(a, "--bind-data") || !strcmp(a, "--ro-bind-data")) {
            if (i + 2 >= argc) abw_die("%s takes two arguments", a);
            int fd = -1;
            if (parse_fd(argv[++i], &fd) != 0) abw_die("%s takes two arguments", a);
            if (add_data_fd(o, fd) != 0) abw_die("too many data file descriptors");
            abw_fs_op_t *op = add_fs_op(o, ABW_FS_DATA);
            op->fd = fd;
            op->dst = argv[++i];
            op->mode = strcmp(a, "--bind-data") ? ABW_MODE_RO : ABW_MODE_RW;
            op->perms = pending_perms;
            op->perms_set = pending_perms_set;
            pending_perms_set = false;
            continue;
        }
        if (!strcmp(a, "--remount-ro")) {
            if (++i >= argc) abw_die("--remount-ro takes one argument");
            abw_fs_op_t *op = add_fs_op(o, ABW_FS_REMOUNT_RO);
            op->dst = argv[i];
            continue;
        }
        if (!strcmp(a, "--symlink")) {
            if (i + 2 >= argc) abw_die("--symlink takes two arguments");
            abw_fs_op_t *op = add_fs_op(o, ABW_FS_SYMLINK);
            op->src = argv[++i];
            op->dst = argv[++i];
            continue;
        }
        if (!strcmp(a, "--proc") || !strcmp(a, "--dev")) {
            if (++i >= argc) abw_die("%s takes an argument", a);
            abw_fs_op_t *op = add_fs_op(o, !strcmp(a, "--proc") ? ABW_FS_PROC : ABW_FS_DEV);
            op->dst = argv[i];
            continue;
        }
        if (!strcmp(a, "--size")) {
            if (++i >= argc) abw_die("--size takes an argument");
            {   /* bwrap requires a non-zero byte count here */
                char *end = NULL;
                errno = 0;
                unsigned long long v = strtoull(argv[i], &end, 10);
                if (errno != 0 || !end || *end || v == 0)
                    abw_die("--size takes a non-zero number of bytes");
            }
            pending_size_set = true;
            skip_note(a);
            continue;
        }
        if (silent_skip_noarg(a)) { skip_note(a); continue; }
        if (silent_skip_arg(a)) {
            skip_note(a);
            if (++i >= argc) abw_die("%s takes an argument", a);
            continue;
        }
        abw_die("Unknown option %s", a);
    }

    /* A modifier that no following option consumed is a user mistake, not a
     * no-op: bwrap dies here, and silently ignoring it would let a caller
     * believe --perms took effect. Wording follows bwrap. */
    if (pending_perms_set)
        abw_die("--perms must be followed by an option that creates a file");
    if (pending_size_set)
        abw_die("--size must be followed by --tmpfs");

    if (cmd_index < 0 || cmd_index >= argc) {
        abw_cli_usage(stderr);
        abw_exit_fatal();
    }
    o->argv = argv;
    o->argc = argc;
    o->cmd_index = cmd_index;
    return 0;
}
