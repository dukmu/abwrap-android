#define _GNU_SOURCE
#include "abwrap/remote.h"
#include "abwrap/arch.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <unistd.h>

/*
 * Tracee memory transport.
 *
 * Every pathname rewrite needs to read a string out of the tracee and write a
 * rewritten one back, and every one of those happens while the tracee is
 * stopped. Three transports are available and their availability varies with
 * kernel version and SELinux policy, and the third (PTRACE_PEEKDATA) costs one
 * syscall per machine word. Discovering the working transport on every single
 * request multiplied the cost of the common case by a factor of two to three,
 * so the choice is now probed once per process and remembered. The
 * /proc/<pid>/mem descriptor is likewise reused instead of being opened and
 * closed per chunk.
 */

typedef enum {
    TRANSPORT_UNKNOWN = 0,
    TRANSPORT_PROC_VM,
    TRANSPORT_PROC_MEM,
    TRANSPORT_PTRACE,
} transport_t;

#define ABW_REMOTE_MAX_PIDS 16

typedef struct {
    pid_t pid;
    transport_t transport;
    int mem_fd;
} remote_slot_t;

static remote_slot_t remote_slots[ABW_REMOTE_MAX_PIDS];
static unsigned remote_next;

static void drop_mem_fd(remote_slot_t *slot) {
    if (slot->mem_fd >= 0) close(slot->mem_fd);
    slot->mem_fd = -1;
}

/* Drop state for a pid that has exited; also called when the table is full so
 * the descriptor cannot leak across a long session. */
void abw_remote_forget(pid_t pid) {
    for (unsigned i = 0; i < ABW_REMOTE_MAX_PIDS; ++i) {
        if (remote_slots[i].pid != pid) continue;
        drop_mem_fd(&remote_slots[i]);
        remote_slots[i].pid = 0;
        remote_slots[i].transport = TRANSPORT_UNKNOWN;
    }
}

/* Forked children must not inherit the supervisor's cached descriptors: the
 * PIDs they refer to are the parent's view, not the child's. */
void abw_remote_reset(void) {
    for (unsigned i = 0; i < ABW_REMOTE_MAX_PIDS; ++i) {
        drop_mem_fd(&remote_slots[i]);
        remote_slots[i].pid = 0;
        remote_slots[i].transport = TRANSPORT_UNKNOWN;
    }
}

static remote_slot_t *slot_for(pid_t pid) {
    remote_slot_t *free_slot = NULL;
    for (unsigned i = 0; i < ABW_REMOTE_MAX_PIDS; ++i) {
        if (remote_slots[i].pid == pid) return &remote_slots[i];
        if (!remote_slots[i].pid && !free_slot) free_slot = &remote_slots[i];
    }
    if (!free_slot) {
        /* Recycle round-robin; the cached transport is a hint, not state. */
        free_slot = &remote_slots[remote_next++ % ABW_REMOTE_MAX_PIDS];
        drop_mem_fd(free_slot);
    }
    free_slot->pid = pid;
    free_slot->transport = TRANSPORT_UNKNOWN;
    free_slot->mem_fd = -1;
    return free_slot;
}

static int mem_fd_for(remote_slot_t *slot) {
    if (slot->mem_fd >= 0) return slot->mem_fd;
    char path[64];
    int n = snprintf(path, sizeof(path), "/proc/%ld/mem", (long)slot->pid);
    if (n < 0 || (size_t)n >= sizeof(path)) return -ENAMETOOLONG;
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) return -errno;
    slot->mem_fd = fd;
    return fd;
}

/* Returns the byte count transferred (>= 0, possibly short when the range
 * crosses into an unmapped page) or a negative errno. Only hard failures
 * invalidate the cached transport: a short read is a normal, expected result
 * near the end of a mapping and must not force a re-probe. */
static ssize_t proc_mem_io(remote_slot_t *slot, uintptr_t addr, void *buf, size_t len, bool write) {
    int fd = mem_fd_for(slot);
    if (fd < 0) return fd;
    ssize_t n = write ? pwrite(fd, buf, len, (off_t)addr) : pread(fd, buf, len, (off_t)addr);
    if (n >= 0) return n;
    int e = errno;
    /* A cached descriptor goes stale if the tracee dies or its pid is reused. */
    if (e == ESRCH || e == EBADF) {
        drop_mem_fd(slot);
        slot->transport = TRANSPORT_UNKNOWN;
    }
    return -e;
}

/* Same contract as proc_mem_io. */
static ssize_t proc_vm_io(pid_t pid, uintptr_t addr, void *buf, size_t len, bool write) {
#if defined(__linux__)
    struct iovec local = {.iov_base = buf, .iov_len = len};
    struct iovec remote = {.iov_base = (void *)addr, .iov_len = len};
    ssize_t n = write ? process_vm_writev(pid, &local, 1, &remote, 1, 0)
                      : process_vm_readv(pid, &local, 1, &remote, 1, 0);
    if (n >= 0) return n;
    return -errno;
#else
    (void)pid; (void)addr; (void)buf; (void)len; (void)write;
    return -ENOSYS;
#endif
}

static ssize_t ptrace_word_io(pid_t pid, uintptr_t addr, void *buf, size_t len, bool write) {
    size_t off = 0;
    unsigned char *bytes = (unsigned char *)buf;
    while (off < len) {
        size_t take = sizeof(long);
        if (take > len - off) take = len - off;
        long word = 0;
        if (write) {
            if (take < sizeof(long)) {
                errno = 0;
                word = ptrace(PTRACE_PEEKDATA, pid, (void *)(addr + off), 0);
                if (word == -1 && errno) return off > 0 ? (ssize_t)off : -errno;
            }
            memcpy(&word, bytes + off, take);
            if (ptrace(PTRACE_POKEDATA, pid, (void *)(addr + off), (void *)word) != 0)
                return off > 0 ? (ssize_t)off : -errno;
        } else {
            errno = 0;
            word = ptrace(PTRACE_PEEKDATA, pid, (void *)(addr + off), 0);
            if (word == -1 && errno) return off > 0 ? (ssize_t)off : -errno;
            memcpy(bytes + off, &word, take);
        }
        off += take;
    }
    return (ssize_t)off;
}

/* Read/write at most `len` bytes, returning the byte count actually moved.
 * `*hard_error` is set when the failure was not merely a short transfer, so
 * the caller can decide whether to give up or fall back. */
static ssize_t transport_io(pid_t pid, uintptr_t addr, void *buf, size_t len, bool write,
                            bool *hard_error) {
    uintptr_t canon = abw_arch_remote_addr(addr);
    remote_slot_t *slot = slot_for(pid);
    *hard_error = false;

    switch (slot->transport) {
        case TRANSPORT_PROC_VM: {
            ssize_t n = proc_vm_io(pid, canon, buf, len, write);
            if (n >= 0) return n;
            *hard_error = true;
            slot->transport = TRANSPORT_UNKNOWN;
            break;
        }
        case TRANSPORT_PROC_MEM: {
            ssize_t n = proc_mem_io(slot, canon, buf, len, write);
            if (n >= 0) return n;
            *hard_error = true;
            slot->transport = TRANSPORT_UNKNOWN;
            break;
        }
        case TRANSPORT_PTRACE:
            return ptrace_word_io(pid, canon, buf, len, write);
        default:
            break;
    }

    /* Probe once per process: process_vm_* first (no descriptor, fastest),
     * then /proc/<pid>/mem (works on Termux parent->child setups where
     * process_vm_* is restricted), then the ptrace word fallback. */
    ssize_t n = proc_vm_io(pid, canon, buf, len, write);
    if (n > 0) {
        slot->transport = TRANSPORT_PROC_VM;
        return n;
    }
    n = proc_mem_io(slot, canon, buf, len, write);
    if (n > 0) {
        slot->transport = TRANSPORT_PROC_MEM;
        return n;
    }
    *hard_error = n < 0;
    n = ptrace_word_io(pid, canon, buf, len, write);
    if (n > 0) slot->transport = TRANSPORT_PTRACE;
    return n;
}

int abw_remote_read(pid_t pid, uintptr_t addr, void *buf, size_t len) {
    if (len == 0) return 0;
    bool hard = false;
    ssize_t n = transport_io(pid, addr, buf, len, false, &hard);
    if (n == (ssize_t)len) return 0;
    return n < 0 ? (int)n : -EIO;
}

int abw_remote_write(pid_t pid, uintptr_t addr, const void *buf, size_t len) {
    if (len == 0) return 0;
    bool hard = false;
    ssize_t n = transport_io(pid, addr, (void *)buf, len, true, &hard);
    if (n == (ssize_t)len) return 0;
    return n < 0 ? (int)n : -EIO;
}

int abw_remote_read_string(pid_t pid, uintptr_t addr, char out[PATH_MAX]) {
    if (!addr) return -EFAULT;
    uintptr_t canon = abw_arch_remote_addr(addr);

    /* Small chunks: a pathname usually lives well inside one mapping, and a
     * short read (crossing into an unmapped page) is normal rather than an
     * error, so it is used directly instead of retried word by word. */
    size_t off = 0;
    while (off < PATH_MAX) {
        unsigned char chunk[64];
        size_t want = sizeof(chunk);
        if (want > PATH_MAX - off) want = PATH_MAX - off;
        bool hard = false;
        ssize_t got = transport_io(pid, canon + off, chunk, want, false, &hard);
        if (got <= 0) {
            if (off > 0) {
                /* Earlier bytes were valid; the string just is not terminated
                 * in this mapping. Treat the tail as unterminated. */
                out[PATH_MAX - 1] = '\0';
                return -ENAMETOOLONG;
            }
            return got < 0 ? (int)got : -EFAULT;
        }
        memcpy(out + off, chunk, (size_t)got);
        for (size_t i = 0; i < (size_t)got; ++i)
            if (out[off + i] == '\0') return 0;
        off += (size_t)got;
        if ((size_t)got < want) {
            out[PATH_MAX - 1] = '\0';
            return -ENAMETOOLONG;
        }
    }
    out[PATH_MAX - 1] = '\0';
    return -ENAMETOOLONG;
}
