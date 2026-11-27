#define _GNU_SOURCE
#include "abwrap/cli.h"
#include "abwrap/log.h"
#include "abwrap/policy.h"
#include "abwrap/seccomp_filter.h"
#include "abwrap/tracer.h"
#include "abwrap/util.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

/* ------------------------------------------------------------------ */
/* Policy construction helpers                                          */
/* ------------------------------------------------------------------ */

static int auto_virtualize_host_proc(abw_policy_t *p) {
    if (p->proc_enabled) return 0;

    abw_resolved_path_t r;
    int rc = abw_policy_resolve(p, "/proc", false, false, &r);
    if (rc == -ENOENT) return 0;
    if (rc != 0) return rc;

    /* A broad bind such as --ro-bind / / exposes the host procfs.  If we let
     * the generic symlink resolver walk /proc/self, it resolves "self" in the
     * supervisor process rather than in the tracee.  Overlay the virtual proc
     * implementation whenever virtual /proc maps to the real host /proc. */
    char *rp = realpath(r.host_path, NULL);
    if (!rp) return errno == ENOENT ? 0 : -errno;
    bool host_proc = !strcmp(rp, "/proc");
    free(rp);
    if (!host_proc) return 0;
    return abw_policy_add_proc(p, "/proc");
}

static int add_android_base(abw_policy_t *p) {
    const char *paths[] = {"/system", "/apex", "/vendor", "/product", "/odm", "/dev"};
    for (size_t i = 0; i < sizeof(paths)/sizeof(paths[0]); ++i) {
        if (access(paths[i], F_OK) == 0) {
            int rc = abw_policy_add_bind(p, paths[i], paths[i], ABW_MODE_RO, true);
            if (rc != 0) return rc;
        }
    }
    if (!p->proc_enabled && access("/proc", F_OK) == 0) {
        int rc = abw_policy_add_proc(p, "/proc");
        if (rc != 0) return rc;
    }
    const char *prefix = getenv("PREFIX");
    if (prefix && prefix[0] == '/' && access(prefix, F_OK) == 0) {
        int rc = abw_policy_add_bind(p, prefix, prefix, ABW_MODE_RO, true);
        if (rc != 0) return rc;
    }
    return abw_policy_add_ephemeral(p, "/tmp", "tmpfs");
}

/* ------------------------------------------------------------------ */
/* File descriptor hygiene in the child                                 */
/* ------------------------------------------------------------------ */

static bool fd_preserved(const abw_options_t *o, int fd, int mode_fd) {
    if (fd <= 2 || fd == mode_fd) return true;
    if (fd == o->info_fd || fd == o->json_status_fd) return true;
    for (size_t i = 0; i < o->preserve_fd_count; ++i)
        if (o->preserve_fds[i] == fd) return true;
    return false;
}

static void close_unpreserved_fds(const abw_options_t *o, int mode_fd) {
    DIR *d = opendir("/proc/self/fd");
    if (d) {
        int dfd = dirfd(d);
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            char *end = NULL;
            long v = strtol(de->d_name, &end, 10);
            if (!end || *end || v < 0 || v > 1<<20) continue;
            int fd = (int)v;
            if (fd == dfd || fd_preserved(o, fd, mode_fd)) continue;
            close(fd);
        }
        closedir(d);
        return;
    }
    long maxfd = sysconf(_SC_OPEN_MAX);
    if (maxfd < 0 || maxfd > 65536) maxfd = 65536;
    for (int fd = 3; fd < maxfd; ++fd)
        if (!fd_preserved(o, fd, mode_fd)) close(fd);
}

/* ------------------------------------------------------------------ */
/* --info-fd / --json-status-fd                                         */
/* ------------------------------------------------------------------ */

static int write_fd_all(int fd, const char *data, size_t len) {
    while (len > 0) {
        ssize_t n = write(fd, data, len);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) return -EIO;
        data += n;
        len -= (size_t)n;
    }
    return 0;
}

static void emit_child_info(int fd, const char *key, pid_t child, const char *session) {
    if (fd < 0) return;
    char buf[6 * PATH_MAX + 128];
    int prefix = snprintf(buf, 128, "{\"child-pid\": %d, \"%s\": \"", (int)child, key);
    if (prefix < 0 || prefix >= 128 || strnlen(session, PATH_MAX) == PATH_MAX) return;
    char *out = buf + prefix;
    const char hex[] = "0123456789abcdef";
    for (const unsigned char *p = (const unsigned char *)session; *p; ++p) {
        if (*p == '"' || *p == '\\') {
            *out++ = '\\';
            *out++ = (char)*p;
        } else if (*p < 0x20) {
            memcpy(out, "\\u00", 4);
            out += 4;
            *out++ = hex[*p >> 4];
            *out++ = hex[*p & 0xf];
        } else {
            *out++ = (char)*p;
        }
    }
    memcpy(out, "\"}\n", 3);
    (void)write_fd_all(fd, buf, (size_t)(out - buf) + 3);
}

static void emit_status_exit(const abw_options_t *o, int status) {
    if (o->json_status_fd < 0) return;
    char buf[128];
    int n = snprintf(buf, sizeof(buf), "{\"exit-code\": %d}\n", status);
    if (n > 0 && (size_t)n < sizeof(buf))
        (void)write_fd_all(o->json_status_fd, buf, (size_t)n);
}

/* ------------------------------------------------------------------ */
/* Child setup helpers                                                  */
/* ------------------------------------------------------------------ */

static void install_die_with_parent(void) {
    errno = 0;
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0) {
        abw_warn("--die-with-parent: PR_SET_PDEATHSIG failed: %s", strerror(errno));
        return;
    }
    int back = 0;
    if (prctl(PR_GET_PDEATHSIG, &back, 0, 0, 0) == 0 && back != SIGKILL)
        abw_warn("--die-with-parent: kernel reports pdeathsig %d, expected SIGKILL", back);
}

/*
 * bwrap documents --die-with-parent as "child dies when bwrap *or bwrap's
 * parent* dies". The child-side pdeathsig only covers the first half: if the
 * supervisor's parent exits, the supervisor is reparented to init and keeps
 * running forever. Arm the supervisor with pdeathsig too, so the whole chain
 * collapses. SIGTERM (not SIGKILL) is used so the session tree is still
 * removed by the normal signal path.
 */
static void install_supervisor_die_with_parent(pid_t expected_parent) {
    if (prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0) != 0) {
        abw_warn("--die-with-parent: supervisor PR_SET_PDEATHSIG failed: %s", strerror(errno));
        return;
    }
    /* The parent may already have exited between fork/exec and this call, in
     * which case the signal will never be delivered. Detect and honour it. */
    if (getppid() != expected_parent) {
        abw_warn("--die-with-parent: parent already exited; shutting down");
        raise(SIGTERM);
    }
}

static void wait_block_fd(int fd) {
    if (fd < 0) return;
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    for (;;) {
        int rc = poll(&pfd, 1, -1);
        if (rc >= 0) break;
        if (errno != EINTR) break;
    }
}

/* ------------------------------------------------------------------ */
/* main                                                                 */
/* ------------------------------------------------------------------ */

int main(int argc, char **argv) {
    abw_options_t opt;
    if (abw_cli_parse(&opt, argc, argv) != 0) return 0;

    abw_log_level_t level = opt.quiet ? ABW_LOG_ERROR : (opt.verbose ? ABW_LOG_DEBUG : ABW_LOG_INFO);
    int lrc = abw_log_init(opt.log_file, level);
    if (lrc != 0) {
        fprintf(stderr, "abwrap: cannot open log %s: %s\n", opt.log_file, strerror(-lrc));
        return 2;
    }
    abw_log_set_level_prefix(opt.level_prefix);
    abw_cleanup_install_handlers();
    if (opt.die_with_parent) install_supervisor_die_with_parent(getppid());

    abw_policy_t policy;
    int rc = abw_policy_init(&policy, opt.state_dir);
    if (rc != 0) abw_die("cannot create session root: %s", strerror(-rc));

    rc = abw_cli_apply_fs_ops(&opt, &policy);
    if (rc != 0) abw_die("filesystem setup failed: %s", strerror(-rc));
    if (opt.android_base) {
        rc = add_android_base(&policy);
        if (rc != 0) abw_die("--android-base: %s", strerror(-rc));
    }
    rc = auto_virtualize_host_proc(&policy);
    if (rc != 0) abw_die("auto /proc virtualization: %s", strerror(-rc));
    rc = abw_policy_prepare(&policy);
    if (rc != 0) abw_die("prepare virtual root: %s", strerror(-rc));

    char vcwd[PATH_MAX];
    if (opt.chdir) {
        rc = abw_virtual_abspath("/", opt.chdir, vcwd);
        if (rc != 0) abw_die("invalid --chdir: %s", strerror(-rc));
    } else {
        strcpy(vcwd, "/");
    }
    abw_resolved_path_t cwd_res;
    rc = abw_policy_resolve(&policy, vcwd, true, false, &cwd_res);
    if (rc != 0) abw_die("chdir %s: %s", vcwd, strerror(-rc));
    struct stat cwd_st;
    if (stat(cwd_res.host_path, &cwd_st) != 0 || !S_ISDIR(cwd_st.st_mode))
        abw_die("chdir target is not a directory: %s", vcwd);

    char vexec[PATH_MAX];
    /* Use the post---args-expansion vector: --args FD may contribute the
     * command itself. */
    char **cargv = opt.argv;
    rc = abw_policy_find_executable(&policy, cargv[opt.cmd_index], vcwd,
                                    abw_options_effective_path(&opt), vexec);
    if (rc != 0)
        abw_die("command not found in virtual filesystem: %s (%s)", cargv[opt.cmd_index], strerror(-rc));

    char **child_argv = &cargv[opt.cmd_index];
    if (opt.argv0) child_argv[0] = opt.argv0;

    if (opt.seccomp_fd >= 0) {
        /* Arbitrary caller BPF cannot be merged with the internal TRACE policy
         * without changing its meaning, so it is not installed. Say so once
         * instead of silently pretending it was applied. */
        abw_warn("--seccomp: caller-supplied filters are not applied in this build; "
                 "the internal mediation policy still runs");
    }

    int mode_pipe[2];
    if (pipe(mode_pipe) != 0) abw_die("pipe: %s", strerror(errno));
    pid_t parent_pid = getpid();
    pid_t child = fork();
    if (child < 0) abw_die("fork: %s", strerror(errno));
    if (child == 0) {
        close(mode_pipe[0]);
        if (opt.die_with_parent) {
            install_die_with_parent();
            /* Close the fork->prctl race: if the parent already died, the
             * pdeathsig has effectively fired on a still-childless process
             * and will never be delivered. */
            if (getppid() != parent_pid) _exit(125);
        }
        if (opt.new_session) (void)setsid();
        if (chdir(cwd_res.host_path) != 0) _exit(126);
        abw_options_apply_env(&opt);

        if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0) _exit(125);
        wait_block_fd(opt.block_fd);
        /* Close inherited descriptors before installing SECCOMP_RET_TRACE:
         * opendir("/proc/self/fd") itself performs filesystem syscalls. */
        close_unpreserved_fds(&opt, mode_pipe[1]);

        abw_backend_t selected = opt.backend;
        if (selected == ABW_BACKEND_AUTO || selected == ABW_BACKEND_SECCOMP_TRACE) {
            int frc = abw_install_trace_filter();
            if (frc == 0) selected = ABW_BACKEND_SECCOMP_TRACE;
            else if (opt.backend == ABW_BACKEND_SECCOMP_TRACE) _exit(125);
            else {
                selected = ABW_BACKEND_PTRACE;
            }
        }
        char c = selected == ABW_BACKEND_SECCOMP_TRACE ? 'S' : 'P';
        if (write_fd_all(mode_pipe[1], &c, 1) != 0) _exit(125);
        close(mode_pipe[1]);
        raise(SIGSTOP);
        execve(vexec, child_argv, environ);
        _exit(errno == ENOENT ? 127 : 126);
    }

    close(mode_pipe[1]);
    char mode = 0;
    ssize_t nr;
    do {
        nr = read(mode_pipe[0], &mode, 1);
    } while (nr < 0 && errno == EINTR);
    close(mode_pipe[0]);
    if (nr != 1 || (mode != 'S' && mode != 'P')) {
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        abw_die("sandbox backend initialization failed (ptrace/seccomp blocked by kernel or SELinux)");
    }

    /* The tracee now exists and may start writing to fd 2 at any moment; from
     * here on supervisor diagnostics go to the dedicated log only. */
    abw_log_seal_stderr();

    abw_backend_t selected = mode == 'S' ? ABW_BACKEND_SECCOMP_TRACE : ABW_BACKEND_PTRACE;
    if (opt.backend == ABW_BACKEND_AUTO && selected == ABW_BACKEND_PTRACE)
        abw_warn("selective seccomp unavailable; using the slower ptrace fallback");
    abw_info("backend=%s session=%s log=%s",
             selected == ABW_BACKEND_SECCOMP_TRACE ? "seccomp-trace" : "ptrace",
             policy.session_root, abw_log_path() ? abw_log_path() : "(none)");

    emit_child_info(opt.info_fd, "session", child, policy.session_root);
    emit_child_info(opt.json_status_fd, "abwrap-session", child, policy.session_root);

    abw_trace_config_t cfg = {.policy = &policy, .backend = selected, .verbose = opt.verbose};
    int status = abw_trace_loop(child, &cfg);
    if (status < 0) status = 125;

    emit_status_exit(&opt, status);

    if (abw_shutdown_requested()) {
        abw_cleanup_run();
        abw_shutdown_reraise();
    }
    abw_policy_destroy(&policy);
    abw_log_close();
    return status;
}
