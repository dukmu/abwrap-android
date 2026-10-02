#pragma once

#include "abwrap/common.h"
#include "abwrap/policy.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

/*
 * Command line front end.
 *
 * Parsing is deliberately declarative: the CLI produces an ordered list of
 * filesystem operations plus runtime options, and main() applies them to an
 * already-initialised policy.  That split keeps argument handling free of
 * session/backing concerns and, more importantly, means no option can be
 * picked up from beyond `--` (where the sandboxed program's own argv starts).
 */

typedef enum {
    ABW_ENV_SET,
    ABW_ENV_UNSET,
} abw_env_kind_t;

typedef struct {
    abw_env_kind_t kind;
    char *name;
    char *value;
} abw_env_op_t;

typedef enum {
    ABW_FS_BIND,          /* src, dst, mode, try_only            */
    ABW_FS_DATA,          /* fd, dst, mode, perms                */
    ABW_FS_EPHEMERAL,     /* dst, kind ("tmpfs"/"dir")           */
    ABW_FS_SYMLINK,       /* target, dst                         */
    ABW_FS_PROC,          /* dst                                 */
    ABW_FS_DEV,           /* dst                                 */
    ABW_FS_REMOUNT_RO,    /* dst                                 */
    ABW_FS_CHMOD,         /* dst, perms (real chmod on the host) */
} abw_fs_op_kind_t;

typedef struct {
    abw_fs_op_kind_t kind;
    char *src;
    char *dst;
    long fd;
    abw_mode_t mode;
    bool try_only;
    unsigned perms;
    bool perms_set;
} abw_fs_op_t;

typedef struct {
    abw_backend_t backend;
    bool verbose;
    bool quiet;
    bool level_prefix;
    bool clearenv;
    bool die_with_parent;
    bool new_session;
    bool android_base;
    bool help;
    bool version;
    char *chdir;
    char *argv0;
    char *state_dir;
    char *log_file;
    abw_env_op_t env_ops[ABW_MAX_ENV_OPS];
    size_t env_count;
    abw_fs_op_t fs_ops[ABW_MAX_FS_OPS];
    size_t fs_count;
    int preserve_fds[ABW_MAX_PRESERVE_FDS];
    size_t preserve_fd_count;
    int data_fds[ABW_MAX_DATA_FDS];
    size_t data_fd_count;
    int info_fd;
    int json_status_fd;
    int block_fd;
    int args_fd;
    int seccomp_fd;
    /* argv after --args FD expansion; cmd_index indexes this array, not the
     * original argv. */
    char **argv;
    int argc;
    int cmd_index;
} abw_options_t;

void abw_cli_usage(FILE *f);

/* Returns 0 when a command was found (o->cmd_index is set), 1 when the run is
 * complete (--help/--version), or calls abw_die() on a usage error. */
int abw_cli_parse(abw_options_t *o, int argc, char **argv);

/* Apply the parsed filesystem operations to `policy`. Must be called after the
 * policy (and therefore the session directory) exists. */
int abw_cli_apply_fs_ops(const abw_options_t *o, abw_policy_t *policy);

/* PATH resolution after applying --clearenv/--setenv/--unsetenv. */
const char *abw_options_effective_path(const abw_options_t *o);
/* Apply --clearenv/--setenv/--unsetenv in the forked child. Never returns on
 * failure. */
void abw_options_apply_env(const abw_options_t *o);
