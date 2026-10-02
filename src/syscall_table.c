#define _GNU_SOURCE
#include "abwrap/syscall_table.h"

#include <stdbool.h>
#include <string.h>

/* Index size: comfortably above the largest syscall number on the supported
 * architectures (x86_64 ~460, aarch64 ~460) so lookup is a single array access
 * on the hot path. */
#define ABW_SYSCALL_INDEX_MAX 1024

static const abw_syscall_def_t table[] = {
#define ABW_SYSCALL(nr, name, action, path_arg, dirfd_arg, path_flags, \
                    path2_arg, dirfd2_arg, path2_flags, post) \
    { (nr), (name), (action), (path_arg), (dirfd_arg), (path_flags), \
      (path2_arg), (dirfd2_arg), (path2_flags), (post) },
#include "syscall_list.inc"
#undef ABW_SYSCALL
};

static int16_t index_slots[ABW_SYSCALL_INDEX_MAX];
static bool index_ready;

static void build_index(void) {
    for (size_t i = 0; i < ABW_SYSCALL_INDEX_MAX; ++i) index_slots[i] = -1;
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); ++i) {
        long nr = table[i].nr;
        if (nr >= 0 && nr < ABW_SYSCALL_INDEX_MAX) index_slots[nr] = (int16_t)i;
    }
    index_ready = true;
}

const abw_syscall_def_t *abw_syscall_table(size_t *count) {
    if (count) *count = sizeof(table) / sizeof(table[0]);
    return table;
}

const abw_syscall_def_t *abw_syscall_lookup(long nr) {
    if (!index_ready) build_index();
    if (nr < 0 || nr >= ABW_SYSCALL_INDEX_MAX) return NULL;
    int16_t idx = index_slots[nr];
    return idx < 0 ? NULL : &table[idx];
}
