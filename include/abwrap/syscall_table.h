#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
/* SYS_* constants: the table is guarded by #ifdef on these, so they must be
 * visible before syscall_list.inc is expanded. */
#include <sys/syscall.h>

/*
 * Syscall mediation table.
 *
 * The set of syscalls abwrap traps and the set it knows how to handle used to
 * be maintained as two hand-written lists (a seccomp filter and an if/else
 * chain). Forgetting one entry in the filter silently disabled enforcement for
 * that syscall, so this is now a single table: `abw_install_trace_filter()`
 * generates the BPF program from it and the supervisor dispatches through it.
 */

typedef enum {
    /* Trapped for observation only; the supervisor performs no rewrite. */
    ABW_ACT_ALLOW = 0,
    /* One pathname at path_arg, relative to dirfd_arg (or AT_FDCWD). */
    ABW_ACT_PATH,
    /* Pathname + write intent derived from the open(2) flags register. */
    ABW_ACT_OPEN,
    /* openat2(2): read struct open_how to decide follow/missing/write. */
    ABW_ACT_OPENAT2,
    /* Two pathnames (rename/link/symlink families). */
    ABW_ACT_PATH2,
    /* utimensat(2): NULL pathname means "operate on the dirfd itself". */
    ABW_ACT_UTIMENSAT,
    /* fd-only mutation (ftruncate, fchmod, fsetxattr, fallocate, ...). */
    ABW_ACT_FD_WRITE,
    /* chdir/ftruncate-style fd that must resolve to a visible object. */
    ABW_ACT_FD_CHECK,
    /* getcwd(2): result needs virtualising at the exit stop. */
    ABW_ACT_GETCWD,
    /* readlink/readlinkat with magic-link emulation. */
    ABW_ACT_READLINK,
    /* Always refused: kernel namespace / mount / supervisor-escape surface. */
    ABW_ACT_DENY,
    /* clone(2) with a flag register. */
    ABW_ACT_CLONE,
    /* clone3(2) with a struct clone_args argument. */
    ABW_ACT_CLONE3,
} abw_action_t;

/* Per-path behaviour. */
#define ABW_PF_FOLLOW            0x01  /* follow a final symlink */
#define ABW_PF_MISSING_OK        0x02  /* ENOENT on the final component is fine */
#define ABW_PF_WRITE             0x04  /* requires RW policy */
#define ABW_PF_PROTECT_MOUNTPOINT 0x08 /* refuse to unlink a bind mountpoint */
#define ABW_PF_FOLLOW_FROM_OFLAGS 0x10 /* follow = !(flags & O_NOFOLLOW) */
#define ABW_PF_FOLLOW_FROM_AFLAGS 0x20 /* follow = !(flags & AT_SYMLINK_NOFOLLOW) */
#define ABW_PF_FOLLOW_FROM_LINKFLAGS 0x40 /* follow = !!(flags & AT_SYMLINK_FOLLOW) */
#define ABW_PF_FOLLOW_FROM_INMASK 0x80 /* follow = !(mask & IN_DONT_FOLLOW) */
#define ABW_PF_EMPTY_PATH        0x100 /* honour AT_EMPTY_PATH as an fd reference */
#define ABW_PF_FLAGS_ARG_SHIFT   9     /* bits 9..12: register holding those flags */

typedef enum {
    ABW_POST_NONE = 0,
    ABW_POST_GETCWD,
    ABW_POST_READLINK,
} abw_post_t;

typedef struct {
    long nr;
    const char *name;
    uint8_t action;
    uint8_t path_arg;
    int8_t dirfd_arg; /* -1 means AT_FDCWD */
    uint16_t path_flags;
    uint8_t path2_arg;
    int8_t dirfd2_arg;
    uint16_t path2_flags;
    uint8_t post;
} abw_syscall_def_t;

#define ABW_PF_FLAGS_ARG(flags, reg) \
    ((uint16_t)((flags) | (((uint16_t)(reg)) << ABW_PF_FLAGS_ARG_SHIFT)))

static inline int abw_syscall_flags_arg(uint16_t path_flags) {
    return (int)(path_flags >> ABW_PF_FLAGS_ARG_SHIFT);
}

#define ABW_DIRFD_CWD (-1)

const abw_syscall_def_t *abw_syscall_table(size_t *count);
const abw_syscall_def_t *abw_syscall_lookup(long nr);
