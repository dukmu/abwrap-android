#define _GNU_SOURCE
#include "abwrap/seccomp_filter.h"
#include "abwrap/syscall_table.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <linux/filter.h>
#include <linux/seccomp.h>

#ifndef SECCOMP_RET_TRACE
#define SECCOMP_RET_TRACE 0x7ff00000U
#endif

/*
 * The filter is generated from the same table the supervisor dispatches with,
 * so the two can no longer drift: every mediated syscall is trapped, and every
 * trapped syscall has a handler.
 *
 * The program is a linear scan, which is fine for ~85 entries and keeps the
 * code obvious. Layout:
 *   [load nr] [nr == X -> TRACE ...] [ALLOW]
 */
int abw_install_trace_filter(void) {
    size_t count = 0;
    const abw_syscall_def_t *table = abw_syscall_table(&count);
    size_t max = count * 2 + 4;
    struct sock_filter *filter = calloc(max, sizeof(*filter));
    if (!filter) return -ENOMEM;

    size_t n = 0;
#define STMT(code, k) (filter[n++] = (struct sock_filter)BPF_STMT((code), (k)))
#define JUMP(code, k, jt, jf) (filter[n++] = (struct sock_filter)BPF_JUMP((code), (k), (jt), (jf)))

    STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    for (size_t i = 0; i < count; ++i) {
        long nr = table[i].nr;
        if (nr < 0 || nr > 0x7fffffffL) continue;
        JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, 1);
        STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE);
    }
    STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
#undef STMT
#undef JUMP

    struct sock_fprog prog = {
        .len = (unsigned short)n,
        .filter = filter,
    };
    int rc = 0;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) rc = -errno;
#ifdef SYS_seccomp
    else if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) rc = -errno;
#else
    else if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) rc = -errno;
#endif
    free(filter);
    return rc;
}
