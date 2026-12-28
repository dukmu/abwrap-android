#define _GNU_SOURCE
#include "abwrap/tracer.h"
#include "abwrap/arch.h"
#include "abwrap/log.h"
#include "abwrap/remote.h"
#include "abwrap/procfs.h"
#include "abwrap/syscall_table.h"
#include "abwrap/util.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/inotify.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__x86_64__)
#include <sys/user.h>
#elif defined(__aarch64__)
#include <elf.h>
#else
#error "abwrap currently supports x86_64 and aarch64"
#endif

#ifndef __WALL
#define __WALL 0x40000000
#endif
#ifndef PTRACE_O_EXITKILL
#define PTRACE_O_EXITKILL (1 << 20)
#endif
#ifndef PTRACE_EVENT_SECCOMP
#define PTRACE_EVENT_SECCOMP 7
#endif
#ifndef PTRACE_O_TRACESECCOMP
#define PTRACE_O_TRACESECCOMP (1 << PTRACE_EVENT_SECCOMP)
#endif
#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif
#ifndef AT_SYMLINK_NOFOLLOW
#define AT_SYMLINK_NOFOLLOW 0x100
#endif
#ifndef AT_SYMLINK_FOLLOW
#define AT_SYMLINK_FOLLOW 0x400
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#ifndef O_PATH
#define O_PATH 010000000
#endif
#ifndef O_TMPFILE
#define O_TMPFILE (020000000 | O_DIRECTORY)
#endif

#ifndef CLONE_NEWNS
#define CLONE_NEWNS 0x00020000
#endif
#ifndef CLONE_UNTRACED
#define CLONE_UNTRACED 0x00800000
#endif
#ifndef CLONE_NEWCGROUP
#define CLONE_NEWCGROUP 0x02000000
#endif
#ifndef CLONE_NEWUTS
#define CLONE_NEWUTS 0x04000000
#endif
#ifndef CLONE_NEWIPC
#define CLONE_NEWIPC 0x08000000
#endif
#ifndef CLONE_NEWUSER
#define CLONE_NEWUSER 0x10000000
#endif
#ifndef CLONE_NEWPID
#define CLONE_NEWPID 0x20000000
#endif
#ifndef CLONE_NEWNET
#define CLONE_NEWNET 0x40000000
#endif
#ifndef IN_DONT_FOLLOW
#define IN_DONT_FOLLOW 0x02000000
#endif

struct abw_open_how {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};

typedef struct {
#if defined(__x86_64__)
    struct user_regs_struct raw;
#elif defined(__aarch64__)
    struct {
        uint64_t regs[31];
        uint64_t sp;
        uint64_t pc;
        uint64_t pstate;
    } raw;
#endif
} abw_regs_t;

typedef enum { POST_NONE = 0, POST_GETCWD, POST_READLINK } post_kind_t;

typedef struct trace_state {
    pid_t pid;
    pid_t tgid;
    bool in_syscall;
    int pending_errno;
    post_kind_t post_kind;
    uintptr_t post_buf;
    size_t post_size;
    bool pending_ret_valid;
    long pending_ret;
    bool syscall_nr_override_valid;
    long syscall_nr_override;
    /* Set when the supervisor modified the register set, so an unchanged stop
     * can skip the PTRACE_SETREGSET syscall entirely. */
    bool regs_dirty;
    struct trace_state *next;
} trace_state_t;

static trace_state_t *states;

static pid_t tracee_tgid(pid_t pid) {
    char path[128];
    if (snprintf(path, sizeof(path), "/proc/%d/status", pid) >= (int)sizeof(path)) return pid;
    FILE *f = fopen(path, "r");
    if (!f) return pid;
    char line[256];
    long value = pid;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "Tgid:%ld", &value) == 1) break;
    }
    fclose(f);
    return value > 0 ? (pid_t)value : pid;
}

static bool traced_pid_visible(pid_t pid, void *opaque) {
    (void)opaque;
    for (trace_state_t *s = states; s; s = s->next)
        if (s->pid == pid || s->tgid == pid) return true;
    return false;
}

static bool traced_tgid_present(pid_t tgid) {
    for (trace_state_t *s = states; s; s = s->next) if (s->tgid == tgid) return true;
    return false;
}

static trace_state_t *state_get(pid_t pid, bool create) {
    for (trace_state_t *s = states; s; s = s->next) if (s->pid == pid) return s;
    if (!create) return NULL;
    trace_state_t *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->pid = pid;
    s->tgid = tracee_tgid(pid);
    s->next = states;
    states = s;
    return s;
}

static void state_remove(pid_t pid) {
    trace_state_t **pp = &states;
    while (*pp) {
        if ((*pp)->pid == pid) {
            trace_state_t *old = *pp;
            *pp = old->next;
            free(old);
            return;
        }
        pp = &(*pp)->next;
    }
}

static int regs_get(pid_t pid, abw_regs_t *r) {
#if defined(__x86_64__)
    return ptrace(PTRACE_GETREGS, pid, 0, &r->raw) == 0 ? 0 : -errno;
#elif defined(__aarch64__)
    struct iovec io = {.iov_base = &r->raw, .iov_len = sizeof(r->raw)};
    return ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &io) == 0 ? 0 : -errno;
#endif
}

static int regs_set(pid_t pid, const abw_regs_t *r) {
#if defined(__x86_64__)
    return ptrace(PTRACE_SETREGS, pid, 0, &r->raw) == 0 ? 0 : -errno;
#elif defined(__aarch64__)
    struct iovec io = {.iov_base = (void *)&r->raw, .iov_len = sizeof(r->raw)};
    return ptrace(PTRACE_SETREGSET, pid, (void *)NT_PRSTATUS, &io) == 0 ? 0 : -errno;
#endif
}

static long regs_nr(const abw_regs_t *r) {
#if defined(__x86_64__)
    return (long)r->raw.orig_rax;
#else
    return (long)r->raw.regs[8];
#endif
}

static void regs_set_nr(abw_regs_t *r, long nr) {
#if defined(__x86_64__)
    r->raw.orig_rax = (unsigned long)nr;
#else
    r->raw.regs[8] = (uint64_t)nr;
#endif
}

/*
 * Cancelling an in-flight syscall.
 *
 * The traditional trick is to set the syscall number to an invalid value such
 * as -1.  That relies on an undisturbed `sys_call_table` lookup returning
 * -ENOSYS, which is only true while nothing else has installed a seccomp
 * filter.  abwrap is routinely nested inside another sandbox (Android app
 * runtimes, Termux, agent frameworks) whose filter default action is
 * SECCOMP_RET_TRAP: the kernel then turns the bogus number into SIGSYS and the
 * tracee dies with signal 31 instead of seeing a synthetic return value.
 *
 * So instead of an invalid number we substitute a syscall that
 *   - is always enabled in every seccomp policy we can meet (including
 *     Android's app policy, where it is used by the crash handler), and
 *   - is harmless when it actually executes on platforms without ptrace
 *     syscall-number redirection (aarch64 without NT_ARM_SYSTEM_CALL).
 *
 * The observable result is still produced by forcing the return value at the
 * syscall-exit stop, which is what callers of this helper rely on.
 */
#ifndef ABW_CANCEL_SYSCALL_NR
#if defined(SYS_getpid)
#define ABW_CANCEL_SYSCALL_NR SYS_getpid
#else
#define ABW_CANCEL_SYSCALL_NR 172
#endif
#endif

static long cancel_syscall_nr(void) {
    return (long)ABW_CANCEL_SYSCALL_NR;
}

static void regs_request_syscall_nr(trace_state_t *st, abw_regs_t *r, long nr) {
    regs_set_nr(r, nr);
    st->syscall_nr_override_valid = true;
    st->syscall_nr_override = nr;
    st->regs_dirty = true;
}

static int regs_commit_entry(pid_t pid, const abw_regs_t *r, trace_state_t *st) {
    if (st->regs_dirty) {
        int rc = regs_set(pid, r);
        if (rc != 0) return rc;
        st->regs_dirty = false;
    }
    if (!st->syscall_nr_override_valid) return 0;
    long nr = st->syscall_nr_override;
    st->syscall_nr_override_valid = false;
    return abw_arch_commit_syscall_nr(pid, nr);
}

static uint64_t regs_arg(const abw_regs_t *r, int n) {
#if defined(__x86_64__)
    switch (n) {
        case 0: return r->raw.rdi;
        case 1: return r->raw.rsi;
        case 2: return r->raw.rdx;
        case 3: return r->raw.r10;
        case 4: return r->raw.r8;
        case 5: return r->raw.r9;
        default: return 0;
    }
#else
    return n >= 0 && n < 6 ? r->raw.regs[n] : 0;
#endif
}

static void regs_set_arg(abw_regs_t *r, int n, uint64_t v) {
#if defined(__x86_64__)
    switch (n) {
        case 0: r->raw.rdi = v; break;
        case 1: r->raw.rsi = v; break;
        case 2: r->raw.rdx = v; break;
        case 3: r->raw.r10 = v; break;
        case 4: r->raw.r8 = v; break;
        case 5: r->raw.r9 = v; break;
    }
#else
    if (n >= 0 && n < 6) r->raw.regs[n] = v;
#endif
}

static uintptr_t regs_sp(const abw_regs_t *r) {
#if defined(__x86_64__)
    return (uintptr_t)r->raw.rsp;
#else
    return (uintptr_t)r->raw.sp;
#endif
}

static void regs_set_ret(abw_regs_t *r, long v) {
#if defined(__x86_64__)
    r->raw.rax = (unsigned long)v;
#else
    r->raw.regs[0] = (uint64_t)v;
#endif
}

static long regs_ret(const abw_regs_t *r) {
#if defined(__x86_64__)
    return (long)r->raw.rax;
#else
    return (long)r->raw.regs[0];
#endif
}

static int proc_link(pid_t pid, const char *kind, int fd, char out[PATH_MAX]) {
    char path[128];
    if (fd >= 0) snprintf(path, sizeof(path), "/proc/%d/%s/%d", pid, kind, fd);
    else snprintf(path, sizeof(path), "/proc/%d/%s", pid, kind);
    ssize_t n = readlink(path, out, PATH_MAX - 1);
    if (n < 0) return -errno;
    out[n] = '\0';
    char *deleted = strstr(out, " (deleted)");
    if (deleted) *deleted = '\0';
    return 0;
}

static int virtual_base_for_dirfd(pid_t pid, int dirfd, const abw_policy_t *policy, char out[PATH_MAX]) {
    char host[PATH_MAX];
    int rc;
    if (dirfd == AT_FDCWD) rc = proc_link(pid, "cwd", -1, host);
    else rc = proc_link(pid, "fd", dirfd, host);
    if (rc != 0) return rc;
    rc = abw_policy_reverse(policy, host, out);
    if (rc == 0) return 0;
    int pr = abw_procfs_reverse_host(policy, pid, host, traced_pid_visible, NULL, out);
    return pr > 0 ? 0 : (pr < 0 ? pr : rc);
}

static int virtual_path_from_arg(pid_t pid, int dirfd, const char *raw,
                                 const abw_policy_t *policy, char out[PATH_MAX]) {
    if (raw[0] == '/') return abw_path_normalize(raw, out);
    if (!raw[0]) return -ENOENT;
    char base[PATH_MAX];
    int rc = virtual_base_for_dirfd(pid, dirfd, policy, base);
    if (rc != 0) return rc;
    return abw_virtual_abspath(base, raw, out);
}

static int write_scratch_path(pid_t pid, abw_regs_t *regs, int arg_index, int slot, const char *host_path) {
    size_t n = strlen(host_path) + 1;
    if (n > PATH_MAX) return -ENAMETOOLONG;
    uintptr_t sp = regs_sp(regs);
    uintptr_t base = (sp - (uintptr_t)(PATH_MAX * 3 + 1024)) & ~(uintptr_t)15;
    uintptr_t addr = base + (uintptr_t)slot * PATH_MAX;
    int rc = abw_remote_write(pid, addr, host_path, n);
    if (rc != 0) return rc;
    regs_set_arg(regs, arg_index, addr);
    return 0;
}

/* write_scratch_path() only changes a register through this wrapper, so keep
 * the dirty bookkeeping next to the single call site. */

static int fd_mode(pid_t pid, int fd, const abw_policy_t *policy, abw_mode_t *mode);

static int rewrite_path(pid_t pid, abw_regs_t *regs, int arg_index, int dirfd,
                        bool follow_final, bool allow_missing_final,
                        bool require_write, bool protect_mountpoint, bool allow_empty,
                        const abw_policy_t *policy, int slot,
                        abw_resolved_path_t *resolved_out, bool *dirty) {
    char vpath[PATH_MAX], raw_path[PATH_MAX];
    uintptr_t ptr = (uintptr_t)regs_arg(regs, arg_index);
    int rc = ptr == 0 && allow_empty ? 0 : abw_remote_read_string(pid, ptr, raw_path);
    if (rc != 0) return rc;
    if (allow_empty && (ptr == 0 || raw_path[0] == '\0')) {
        abw_mode_t mode = ABW_MODE_RO;
        rc = fd_mode(pid, dirfd, policy, &mode);
        return rc == 0 && require_write && mode != ABW_MODE_RW ? -EROFS : rc;
    }
    rc = virtual_path_from_arg(pid, dirfd, raw_path, policy, vpath);
    if (rc != 0) return rc;
    if (protect_mountpoint && abw_policy_is_mountpoint(policy, vpath)) return -EBUSY;
    abw_resolved_path_t resolved;
    memset(&resolved, 0, sizeof(resolved));
    abw_mode_t proc_mode = ABW_MODE_RO;
    char proc_host[PATH_MAX];
    int ph = abw_procfs_translate(policy, pid, vpath, follow_final, require_write,
                                  traced_pid_visible, NULL, proc_host, &proc_mode);
    if (ph < 0) return ph;
    if (ph > 0) {
        snprintf(resolved.virtual_path, sizeof(resolved.virtual_path), "%s", vpath);
        snprintf(resolved.host_path, sizeof(resolved.host_path), "%s", proc_host);
        resolved.mode = proc_mode;
        resolved.rule = NULL;
    } else {
        rc = abw_policy_resolve(policy, vpath, follow_final, allow_missing_final, &resolved);
        if (rc != 0) return rc;
        if (require_write && resolved.mode != ABW_MODE_RW) return -EROFS;
    }
    /* Identity mapping fast path: with a broad bind such as --ro-bind / / the
     * rewritten host path is byte-identical to the argument for most paths, so
     * the scratch write (and its ptrace/process_vm round trip) is pure
     * overhead. The comparison must be against the *raw* argument, not the
     * normalised virtual path: "/x/.." normalises to "/" but the kernel would
     * still be handed "/x/..", which does not exist on the host. */
    if (strcmp(resolved.host_path, raw_path) != 0) {
        rc = write_scratch_path(pid, regs, arg_index, slot, resolved.host_path);
        if (rc != 0) return rc;
        if (dirty) *dirty = true;
    }
    if (resolved_out) *resolved_out = resolved;
    return 0;
}

static int fd_mode(pid_t pid, int fd, const abw_policy_t *policy, abw_mode_t *mode) {
    char host[PATH_MAX], virt[PATH_MAX];
    int rc = fd == AT_FDCWD ? proc_link(pid, "cwd", -1, host) : proc_link(pid, "fd", fd, host);
    if (rc != 0) return rc;

    /* Pipes and generated proc files can be queried on the open fd without
     * exposing their backing path or allowing filesystem mutations. */
    if (host[0] != '/' || abw_procfs_is_snapshot(policy, host)) {
        *mode = ABW_MODE_RO;
        return 0;
    }

    /* A proc-backed fd is read-only, with one exception: a descriptor that was
     * deliberately reopened from an explicitly writable sandbox object keeps
     * that object's mode. Which objects are writable -- including ephemeral
     * --tmpfs/--dir backing and --bind-data backing -- is a policy question,
     * answered by abw_policy_host_mode() rather than by string matching here. */
    int pr = abw_procfs_reverse_host(policy, pid, host, traced_pid_visible, NULL, virt);
    if (pr > 0) {
        abw_mode_t host_mode = ABW_MODE_RO;
        if (abw_policy_host_mode(policy, host, &host_mode) == 0) *mode = host_mode;
        else *mode = ABW_MODE_RO;
        return 0;
    }
    if (pr < 0 && pr != -ENOENT) return pr;
    return abw_policy_host_mode(policy, host, mode);
}

static bool open_write_intent(uint64_t flags) {
    if ((flags & O_ACCMODE) != O_RDONLY) return true;
    if (flags & (O_CREAT | O_TRUNC)) return true;
    if ((flags & O_TMPFILE) == O_TMPFILE) return true;
    return false;
}

static bool ro_mount_allows_special_open(const char *host_path) {
    struct stat st;
    if (stat(host_path, &st) != 0) return false;
    /* MS_RDONLY protects filesystem metadata/data; it does not make existing
     * device/FIFO/socket endpoints unusable.  /dev/null is the common case. */
    return S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode) ||
           S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode);
}

static int rewrite_open_path(pid_t pid, abw_regs_t *regs, int arg_index, int dirfd,
                             bool follow_final, bool allow_missing_final,
                             uint64_t flags, const abw_policy_t *policy, int slot,
                             bool *dirty) {
    abw_resolved_path_t resolved;
    int rc = rewrite_path(pid, regs, arg_index, dirfd, follow_final, allow_missing_final,
                          false, false, false, policy, slot, &resolved, dirty);
    if (rc != 0) return rc;
    if (open_write_intent(flags) && resolved.mode != ABW_MODE_RW &&
        !ro_mount_allows_special_open(resolved.host_path))
        return -EROFS;
    return 0;
}

static bool dangerous_clone_flags(uint64_t flags) {
    const uint64_t denied = (uint64_t)CLONE_UNTRACED | CLONE_NEWNS | CLONE_NEWCGROUP |
                            CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER |
                            CLONE_NEWPID | CLONE_NEWNET;
    return (flags & denied) != 0;
}

static int emulate_proc_readlink(pid_t pid, abw_regs_t *r, trace_state_t *st,
                                 int path_arg, int dirfd, int buf_arg, int size_arg,
                                 const abw_policy_t *policy) {
    char vpath[PATH_MAX], text[PATH_MAX];
    char raw_path[PATH_MAX];
    int rc = abw_remote_read_string(pid, (uintptr_t)regs_arg(r, path_arg), raw_path);
    if (rc != 0) return rc;
    rc = virtual_path_from_arg(pid, dirfd, raw_path, policy, vpath);
    if (rc != 0) return rc;
    size_t text_len = 0;
    rc = abw_procfs_readlink(policy, pid, vpath, traced_pid_visible, NULL, text, &text_len);
    if (rc <= 0) return rc;
    size_t cap = (size_t)regs_arg(r, size_arg);
    if (cap == 0) return -EINVAL;
    size_t n = text_len < cap ? text_len : cap;
    rc = abw_remote_write(pid, (uintptr_t)regs_arg(r, buf_arg), text, n);
    if (rc != 0) return rc;
    st->pending_ret_valid = true;
    st->pending_ret = (long)n;
    st->post_kind = POST_NONE;
    regs_request_syscall_nr(st, r, cancel_syscall_nr());
    return 1;
}

/* Resolve the "follow the final symlink" decision for a table row. */
static bool row_follow_final(uint16_t path_flags, const abw_regs_t *r) {
    uint16_t mode = path_flags & (ABW_PF_FOLLOW | ABW_PF_FOLLOW_FROM_OFLAGS |
                                  ABW_PF_FOLLOW_FROM_AFLAGS | ABW_PF_FOLLOW_FROM_LINKFLAGS |
                                  ABW_PF_FOLLOW_FROM_INMASK);
    if (mode == ABW_PF_FOLLOW) return true;
    if (mode == 0) return false;
    int reg = abw_syscall_flags_arg(path_flags);
    if (reg < 0 || reg > 5) return false;
    uint64_t flags = regs_arg(r, reg);
    switch (mode) {
        case ABW_PF_FOLLOW_FROM_OFLAGS: return (flags & O_NOFOLLOW) == 0;
        case ABW_PF_FOLLOW_FROM_AFLAGS: return (flags & AT_SYMLINK_NOFOLLOW) == 0;
        case ABW_PF_FOLLOW_FROM_LINKFLAGS: return (flags & AT_SYMLINK_FOLLOW) != 0;
        case ABW_PF_FOLLOW_FROM_INMASK: return (flags & IN_DONT_FOLLOW) == 0;
        default: return false;
    }
}

/* Rewrite one path argument according to a table row. */
static int handle_path_row(pid_t pid, abw_regs_t *r,
                           int path_arg, int dirfd_arg, uint16_t path_flags,
                           const abw_policy_t *policy, int slot, bool *dirty) {
    bool follow_final = row_follow_final(path_flags, r);
    bool allow_missing = (path_flags & ABW_PF_MISSING_OK) != 0;
    bool require_write = (path_flags & ABW_PF_WRITE) != 0;
    bool protect_mp = (path_flags & ABW_PF_PROTECT_MOUNTPOINT) != 0;
    int dirfd = dirfd_arg < 0 ? AT_FDCWD : (int)regs_arg(r, dirfd_arg);

    /* glibc uses an empty string for fstat; newer kernels also accept NULL.
     * Reuse the existing pathname read and check the capability on the fd. */
    bool allow_empty = (path_flags & ABW_PF_EMPTY_PATH) &&
                       (regs_arg(r, abw_syscall_flags_arg(path_flags)) & AT_EMPTY_PATH);

    return rewrite_path(pid, r, path_arg, dirfd, follow_final, allow_missing,
                        require_write, protect_mp, allow_empty, policy, slot, NULL, dirty);
}

/* Whether a cached virtual->host mapping can be invalidated by this syscall.
 * Only operations that can create, remove or re-point a name matter; metadata
 * writes on an already-open fd (ftruncate/fchmod/futimens) and read-only opens
 * cannot change how a later lookup resolves. */
static bool row_can_change_namespace(const abw_syscall_def_t *def) {
    if (!def) return false;
    switch (def->action) {
        case ABW_ACT_PATH2:
            return true;
        case ABW_ACT_PATH:
            return (def->path_flags & ABW_PF_WRITE) != 0;
        default:
            return false;
    }
}

static int handle_entry(pid_t pid, abw_regs_t *r, trace_state_t *st,
                        const abw_policy_t *policy, bool verbose) {
    long nr = regs_nr(r);
    const abw_syscall_def_t *def = abw_syscall_lookup(nr);
    int rc = 0;
    /* Set when the operation demonstrably changes names in the namespace. */
    bool namespace_changed = false;
    /* Any register rewrite must be flushed with PTRACE_SETREGSET; an untouched
     * register set can skip that syscall. */
    st->regs_dirty = false;

    if (!def) {
        /* Not mediated: the seccomp filter never traps it, but the ptrace
         * backend observes every syscall. Leave it to the kernel. */
        return 0;
    }

    switch (def->action) {
        case ABW_ACT_ALLOW:
            break;

        case ABW_ACT_DENY:
            return -EPERM;

        case ABW_ACT_CLONE:
            if (dangerous_clone_flags(regs_arg(r, 0))) return -EPERM;
            break;

        case ABW_ACT_CLONE3: {
            uint64_t flags = 0;
            size_t sz = (size_t)regs_arg(r, 1);
            if (sz < sizeof(flags)) return -EINVAL;
            int rr = abw_remote_read(pid, (uintptr_t)regs_arg(r, 0), &flags, sizeof(flags));
            if (rr != 0) return rr;
            if (dangerous_clone_flags(flags)) return -EPERM;
            break;
        }

        case ABW_ACT_GETCWD:
            /* Nothing to rewrite; the result is virtualised at the exit stop. */
            break;

        case ABW_ACT_FD_WRITE:
        case ABW_ACT_FD_CHECK: {
            abw_mode_t m = ABW_MODE_RO;
            rc = fd_mode(pid, (int)regs_arg(r, def->path_arg), policy, &m);
            if (rc == 0 && def->action == ABW_ACT_FD_WRITE && m != ABW_MODE_RW) rc = -EROFS;
            break;
        }

        case ABW_ACT_UTIMENSAT: {
            uintptr_t pp = (uintptr_t)regs_arg(r, def->path_arg);
            if (pp == 0) {
                abw_mode_t m = ABW_MODE_RO;
                rc = fd_mode(pid, (int)regs_arg(r, def->dirfd_arg), policy, &m);
                if (rc == 0 && m != ABW_MODE_RW) rc = -EROFS;
            } else {
                rc = handle_path_row(pid, r, def->path_arg, def->dirfd_arg,
                                     def->path_flags, policy, 0, &st->regs_dirty);
            }
            break;
        }

        case ABW_ACT_OPEN: {
            /* open/openat: write intent and symlink-follow both come from the
             * flags register, and the RO case must fall back to the
             * special-endpoint exception (e.g. writable /dev/null under an RO
             * bind) instead of a blanket EROFS. */
            int flags_reg = abw_syscall_flags_arg(def->path_flags);
            if (flags_reg < 0 || flags_reg > 5) return -EINVAL;
            uint64_t flags = regs_arg(r, flags_reg);
            int dirfd = def->dirfd_arg < 0 ? AT_FDCWD : (int)regs_arg(r, def->dirfd_arg);
            rc = rewrite_open_path(pid, r, def->path_arg, dirfd, (flags & O_NOFOLLOW) == 0,
                                   (flags & O_CREAT) != 0, flags, policy, 0, &st->regs_dirty);
            /* A plain read open cannot re-point a name; O_CREAT/O_TRUNC can. */
            namespace_changed = open_write_intent(flags);
            break;
        }

        case ABW_ACT_PATH:
            rc = handle_path_row(pid, r, def->path_arg, def->dirfd_arg,
                                 def->path_flags, policy, 0, &st->regs_dirty);
            break;

        case ABW_ACT_OPENAT2: {
            struct abw_open_how how = {0};
            size_t sz = (size_t)regs_arg(r, 3);
            if (sz < sizeof(uint64_t)) {
                rc = -EINVAL;
                break;
            }
            size_t take = sz < sizeof(how) ? sz : sizeof(how);
            rc = abw_remote_read(pid, (uintptr_t)regs_arg(r, 2), &how, take);
            if (rc != 0) break;
            int dirfd = (int)regs_arg(r, def->dirfd_arg);
            bool follow = (how.flags & O_NOFOLLOW) == 0;
            rc = rewrite_open_path(pid, r, def->path_arg, dirfd, follow,
                                   (how.flags & O_CREAT) != 0, how.flags, policy, 0, &st->regs_dirty);
            namespace_changed = open_write_intent(how.flags);
            break;
        }

        case ABW_ACT_PATH2:
            rc = handle_path_row(pid, r, def->path_arg, def->dirfd_arg,
                                 def->path_flags, policy, 0, &st->regs_dirty);
            if (rc == 0)
                rc = handle_path_row(pid, r, def->path2_arg, def->dirfd2_arg,
                                     def->path2_flags, policy, 1, &st->regs_dirty);
            break;

        case ABW_ACT_READLINK: {
            int dirfd = def->dirfd_arg < 0 ? AT_FDCWD : (int)regs_arg(r, def->dirfd_arg);
            int em = emulate_proc_readlink(pid, r, st, def->path_arg, dirfd,
                                           def->path_arg + 1, def->path_arg + 2, policy);
            if (em > 0) rc = 0;
            else if (em < 0) rc = em;
            else rc = handle_path_row(pid, r, def->path_arg, def->dirfd_arg,
                                      def->path_flags, policy, 0, &st->regs_dirty);
            break;
        }
    }

    /* A permitted mutation invalidates cached resolutions. Denied operations
     * change nothing, so the cache survives them (the common case for read
     * workloads that probe paths they are not allowed to write). */
    if (rc == 0 && (namespace_changed || row_can_change_namespace(def)))
        abw_policy_invalidate_cache();

    if (verbose) {
        if (rc == 0) abw_debug("pid %d %s(%ld) allowed/translated", pid, def->name, nr);
        else abw_debug("pid %d %s(%ld) denied: %s", pid, def->name, nr, strerror(-rc));
    }
    return rc;
}

static int finish_postprocess(pid_t pid, trace_state_t *st, abw_regs_t *r, const abw_policy_t *policy) {
    if (st->post_kind == POST_NONE) return 0;
    long ret = regs_ret(r);
    post_kind_t kind = st->post_kind;
    st->post_kind = POST_NONE;
    if (ret <= 0 || st->post_buf == 0 || st->post_size == 0) return 0;

    if (kind == POST_GETCWD) {
        char host[PATH_MAX], virt[PATH_MAX];
        int rc = abw_remote_read(pid, st->post_buf, host, (size_t)ret < PATH_MAX ? (size_t)ret : PATH_MAX - 1);
        if (rc != 0) return rc;
        host[PATH_MAX - 1] = '\0';
        rc = abw_policy_reverse(policy, host, virt);
        if (rc != 0) return 0;
        size_t n = strlen(virt) + 1;
        if (n > st->post_size) {
            regs_set_ret(r, -ERANGE);
            return regs_set(pid, r);
        }
        rc = abw_remote_write(pid, st->post_buf, virt, n);
        if (rc != 0) return rc;
        regs_set_ret(r, (long)n);
        return regs_set(pid, r);
    }

    if (kind == POST_READLINK) {
        size_t nread = (size_t)ret;
        if (nread >= PATH_MAX) nread = PATH_MAX - 1;
        char host[PATH_MAX], virt[PATH_MAX];
        int rc = abw_remote_read(pid, st->post_buf, host, nread);
        if (rc != 0) return rc;
        host[nread] = '\0';
        if (host[0] != '/' || abw_policy_reverse(policy, host, virt) != 0) return 0;
        size_t outn = strlen(virt);
        if (outn > st->post_size) outn = st->post_size;
        rc = abw_remote_write(pid, st->post_buf, virt, outn);
        if (rc != 0) return rc;
        regs_set_ret(r, (long)outn);
        return regs_set(pid, r);
    }
    return 0;
}

/* Exit-stop work is described by the table, so there is no third syscall list
 * to keep in sync. */
static bool syscall_needs_post(long nr) {
    const abw_syscall_def_t *def = abw_syscall_lookup(nr);
    return def && def->post != ABW_POST_NONE;
}

static void setup_postprocess(trace_state_t *st, long nr, const abw_regs_t *r) {
    st->post_kind = POST_NONE;
    const abw_syscall_def_t *def = abw_syscall_lookup(nr);
    if (!def) return;
    switch (def->post) {
        case ABW_POST_GETCWD:
            st->post_kind = POST_GETCWD;
            st->post_buf = (uintptr_t)regs_arg(r, 0);
            st->post_size = (size_t)regs_arg(r, 1);
            break;
        case ABW_POST_READLINK:
            st->post_kind = POST_READLINK;
            st->post_buf = (uintptr_t)regs_arg(r, def->path_arg + 1);
            st->post_size = (size_t)regs_arg(r, def->path_arg + 2);
            break;
        case ABW_POST_NONE:
        default:
            break;
    }
}


static int set_ptrace_options(pid_t pid, abw_backend_t backend) {
    long essential = PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEEXEC | PTRACE_O_TRACECLONE |
                     PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK;
    if (backend == ABW_BACKEND_SECCOMP_TRACE) essential |= PTRACE_O_TRACESECCOMP;
    long opts = essential | PTRACE_O_EXITKILL;
    if (ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)opts) == 0) return 0;
    if (errno != EINVAL) return -errno;
    /* Older Android kernels may lack EXITKILL; process-tree tracing remains
     * essential. Without EXITKILL the tracee tree no longer dies with the
     * supervisor, so --die-with-parent must not be assumed to cover it. */
    abw_warn("PTRACE_O_EXITKILL unavailable; tracees will not be killed if the supervisor dies");
    if (ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)essential) == 0) return 0;
    return -errno;
}

static int resume_pid(pid_t pid, abw_backend_t backend, int sig) {
    int req = backend == ABW_BACKEND_PTRACE ? PTRACE_SYSCALL : PTRACE_CONT;
    if (ptrace(req, pid, 0, (void *)(long)sig) != 0) return -errno;
    return 0;
}

static int deny_current_seccomp_syscall(pid_t pid, abw_regs_t *r, int err) {
    trace_state_t *st = state_get(pid, true);
    if (!st) return -ENOMEM;
    st->pending_errno = err;
    regs_request_syscall_nr(st, r, cancel_syscall_nr()); /* skip real syscall; patch errno at exit */
    int rc = regs_commit_entry(pid, r, st);
    if (rc != 0) return rc;
    if (ptrace(PTRACE_SYSCALL, pid, 0, 0) != 0) return -errno;
    return 1; /* caller must not resume again */
}

int abw_trace_loop(pid_t root_pid, const abw_trace_config_t *cfg) {
    int root_status = 127;
    bool root_seen_exit = false;
    bool shutdown_sent = false;
    trace_state_t *root_state = state_get(root_pid, true);
    if (!root_state) return 125;
    if (abw_procfs_materialize_pid(cfg->policy, root_state->tgid) != 0) return 125;

    for (;;) {
        if (abw_shutdown_requested()) {
            /* A terminating signal arrived. Take the whole tracee tree down
             * and keep reaping until the kernel reports no children, so the
             * session tree can be removed without racing live processes. */
            if (!shutdown_sent) {
                shutdown_sent = true;
                kill(root_pid, SIGKILL);
            }
        }
        int status = 0;
        pid_t pid = waitpid(-1, &status, __WALL);
        if (pid < 0) {
            if (errno == EINTR) continue;
            if (errno == ECHILD) break;
            return 125;
        }

        if (WIFEXITED(status)) {
            if (pid == root_pid) {
                root_status = WEXITSTATUS(status);
                root_seen_exit = true;
            }
            trace_state_t *exit_st = state_get(pid, false);
            pid_t tgid = exit_st ? exit_st->tgid : pid;
            state_remove(pid);
            abw_remote_forget(pid);
            if (!traced_tgid_present(tgid)) abw_procfs_remove_pid(cfg->policy, tgid);
            continue;
        }
        if (WIFSIGNALED(status)) {
            if (pid == root_pid) {
                root_status = 128 + WTERMSIG(status);
                root_seen_exit = true;
            }
            trace_state_t *exit_st = state_get(pid, false);
            pid_t tgid = exit_st ? exit_st->tgid : pid;
            state_remove(pid);
            abw_remote_forget(pid);
            if (!traced_tgid_present(tgid)) abw_procfs_remove_pid(cfg->policy, tgid);
            continue;
        }
        if (!WIFSTOPPED(status)) continue;

        int sig = WSTOPSIG(status);
        unsigned event = (unsigned)status >> 16;
        trace_state_t *st = state_get(pid, true);
        if (!st) return 125;

        if (sig == SIGSTOP) {
            if (set_ptrace_options(pid, cfg->backend) != 0) {
                kill(pid, SIGKILL);
                return 125;
            }
            if (resume_pid(pid, cfg->backend, 0) != 0) return 125;
            continue;
        }

        if (event == PTRACE_EVENT_CLONE || event == PTRACE_EVENT_FORK || event == PTRACE_EVENT_VFORK) {
            unsigned long child = 0;
            ptrace(PTRACE_GETEVENTMSG, pid, 0, &child);
            trace_state_t *child_st = state_get((pid_t)child, true);
            if (!child_st) return 125;
            if (abw_procfs_materialize_pid(cfg->policy, child_st->tgid) != 0) return 125;
            resume_pid(pid, cfg->backend, 0);
            continue;
        }

        if (cfg->backend == ABW_BACKEND_SECCOMP_TRACE && event == PTRACE_EVENT_SECCOMP) {
            abw_regs_t r;
            int rc = regs_get(pid, &r);
            if (rc != 0) return 125;
            long snr = regs_nr(&r);
            rc = handle_entry(pid, &r, st, cfg->policy, cfg->verbose);
            if (rc < 0) {
                int d = deny_current_seccomp_syscall(pid, &r, -rc);
                if (d < 0) return 125;
                continue;
            }
            if (regs_commit_entry(pid, &r, st) != 0) return 125;
            if (st->pending_ret_valid || syscall_needs_post(snr)) {
                if (!st->pending_ret_valid) setup_postprocess(st, snr, &r);
                if (ptrace(PTRACE_SYSCALL, pid, 0, 0) != 0) return 125;
            } else {
                if (ptrace(PTRACE_CONT, pid, 0, 0) != 0) return 125;
            }
            continue;
        }

        if (sig == (SIGTRAP | 0x80)) {
            abw_regs_t r;
            if (regs_get(pid, &r) != 0) return 125;
            if (cfg->backend == ABW_BACKEND_SECCOMP_TRACE) {
                if (st->pending_ret_valid) {
                    regs_set_ret(&r, st->pending_ret);
                    st->pending_ret_valid = false;
                    if (regs_set(pid, &r) != 0) return 125;
                } else if (st->pending_errno) {
                    regs_set_ret(&r, -st->pending_errno);
                    st->pending_errno = 0;
                    if (regs_set(pid, &r) != 0) return 125;
                } else if (st->post_kind != POST_NONE) {
                    if (finish_postprocess(pid, st, &r, cfg->policy) != 0) return 125;
                }
                if (ptrace(PTRACE_CONT, pid, 0, 0) != 0) return 125;
                continue;
            }

            if (!st->in_syscall) {
                st->in_syscall = true;
                long snr = regs_nr(&r);
                int rc = handle_entry(pid, &r, st, cfg->policy, cfg->verbose);
                if (rc < 0) {
                    st->pending_errno = -rc;
                    st->post_kind = POST_NONE;
                    regs_request_syscall_nr(st, &r, cancel_syscall_nr());
                } else if (!st->pending_ret_valid && syscall_needs_post(snr)) {
                    setup_postprocess(st, snr, &r);
                }
                if (regs_commit_entry(pid, &r, st) != 0) return 125;
            } else {
                st->in_syscall = false;
                if (st->pending_ret_valid) {
                    regs_set_ret(&r, st->pending_ret);
                    st->pending_ret_valid = false;
                    if (regs_set(pid, &r) != 0) return 125;
                } else if (st->pending_errno) {
                    regs_set_ret(&r, -st->pending_errno);
                    st->pending_errno = 0;
                    if (regs_set(pid, &r) != 0) return 125;
                } else if (st->post_kind != POST_NONE) {
                    if (finish_postprocess(pid, st, &r, cfg->policy) != 0) return 125;
                }
            }
            if (ptrace(PTRACE_SYSCALL, pid, 0, 0) != 0) return 125;
            continue;
        }

        if (sig == SIGTRAP && event == PTRACE_EVENT_EXEC) {
            /* A procfs mem descriptor addresses the old memory map after
             * execve, even when the PID stays the same. */
            abw_remote_forget(pid);
            /* In PTRACE_SYSCALL mode the exec event replaces an intermediate
             * stop, but a syscall-exit stop can still follow.  Preserve the
             * entry/exit phase so the next stop is not misclassified as a new
             * syscall entry.  Seccomp mode does not use this phase bit. */
            if (cfg->backend == ABW_BACKEND_SECCOMP_TRACE) st->in_syscall = false;
            resume_pid(pid, cfg->backend, 0);
            continue;
        }

        /* Do not reinject synthetic ptrace SIGTRAP. Pass real signals through. */
        int deliver = sig == SIGTRAP ? 0 : sig;
        if (resume_pid(pid, cfg->backend, deliver) != 0) return 125;
    }

    (void)root_seen_exit;
    if (shutdown_sent) return 128 + abw_shutdown_requested();
    return root_status;
}
