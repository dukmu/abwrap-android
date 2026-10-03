# bwrap compatibility matrix

The target is practical CLI compatibility for userland tools when kernel namespace facilities are unavailable.

Status legend: **implemented** = real semantics here; **compatible** = same interface, useful approximation; **skipped** = accepted and ignored (reported at debug level only).

| Option | Status | Semantics |
|---|---|---|
| `--ro-bind SRC DST` | implemented | virtual bind; mutations return `EROFS` |
| `--ro-bind-try SRC DST` | implemented | missing source ignored |
| `--bind SRC DST` | implemented | writable virtual bind |
| `--bind-try SRC DST` | implemented | missing source ignored |
| `--dev-bind SRC DST` | implemented | writable bind alias |
| `--dev-bind-try SRC DST` | implemented | missing source ignored |
| `--bind-fd FD DST` | implemented | binds the object the caller's fd refers to; the fd is resolved through `/proc/self/fd/N` while it is still open |
| `--ro-bind-fd FD DST` | implemented | same, read-only |
| `--remount-ro DST` | implemented | downgrades the matching rule to read-only |
| `--tmpfs DST` | compatible | private ephemeral disk-backed RW directory |
| `--dir DST` | compatible | ephemeral RW directory |
| `--perms OCTAL` | implemented | applies to the next `--file`/`--bind-data`/`--tmpfs`/`--dir` |
| `--size BYTES` | skipped | disk-backed ephemeral storage has no tmpfs size accounting; a dangling `--size` is rejected exactly as bwrap does |
| `--chmod OCTAL DST` | implemented | only synthetic (session-private) objects; a real bind is refused with `EPERM` |
| `--file FD DST` | implemented | copies FD contents into a session-private file |
| `--bind-data FD DST` | implemented | as `--file`, writable |
| `--ro-bind-data FD DST` | implemented | as `--file`, read-only |
| `--symlink TARGET DST` | implemented | declared link participates in path walking, so a covering bind cannot shadow it |
| `--proc DST` | implemented/hybrid | synthetic proc root + controlled host-backed nodes + generated views |
| `--dev DST` | compatible | host `/dev` exposed RO; Android SELinux remains authoritative |
| `--mqueue DST` | skipped | requires a mount |
| `--overlay*`, `--tmp-overlay`, `--ro-overlay` | skipped | requires overlayfs |
| `--chdir DIR` | implemented | virtual cwd; `getcwd()` translated |
| `--clearenv` | implemented | environment cleared before exec |
| `--setenv`, `--unsetenv` | implemented | environment update |
| `--argv0` | implemented | initial `argv[0]` override |
| `--args FD` | implemented | NUL-separated arguments are spliced at the point of the option, so they may carry options and the command |
| `--preserve-fd N` | implemented | preserve selected inherited FD >2 |
| `--die-with-parent` | implemented | child dies when the supervisor or the supervisor's parent dies; failures are reported, and a missing `PTRACE_O_EXITKILL` is warned about |
| `--new-session` | implemented | `setsid()` |
| `--info-fd FD` | implemented | JSON object with `child-pid` and the session directory |
| `--json-status-fd FD` | implemented | JSON-lines: `child-pid` at spawn, `exit-code` at exit |
| `--block-fd FD` | implemented | exec waits for the FD to become readable |
| `--level-prefix` | implemented | `<N>` syslog severity prefix on log lines |
| `--unshare-*`, `--share-user`, `--share-net` | skipped | no namespace creation; tracee `unshare()`/`setns()` are blocked |
| `--userns`, `--userns2`, `--pidns`, `--userns-block-fd` | skipped | no user/pid namespace |
| `--uid`, `--gid`, `--sandbox-uid` | skipped | no UID/GID remap |
| `--hostname` | skipped | no UTS namespace |
| `--cap-add`, `--cap-drop` | skipped | Android app capability set unchanged |
| `--exec-label`, `--file-label` | skipped | no SELinux label transition |
| `--lock-file`, `--sync-fd` | skipped | no namespace to synchronise on |
| `--as-pid-1`, `--disable-userns`, `--assert-userns-disabled`, `--not-a-security-boundary` | skipped | no pid/userns handling to adjust |
| `--seccomp FD`, `--add-seccomp-fd FD` | rejected with a warning | arbitrary caller BPF cannot be merged with the internal TRACE policy without changing its meaning |

## CLI behaviour

The command-line contract, not just the option list, is matched to bwrap:

- **exit codes**: `1` for a fatal setup or usage error (`die()` in bwrap exits
  1, `usage()` uses `EXIT_FAILURE`), `0` for `--help` and `--version`, and the
  sandboxed process's own status otherwise. `128` is reserved for "terminated by
  a signal" and is never used for an argument error.
- **usage line**: `usage: <argv0> [OPTIONS...] [--] COMMAND [ARGS...]`; the `--`
  separator is optional, as it is in bwrap.
- **argument validation**: an unconsumed modifier is an error rather than a
  silent no-op — a dangling `--perms` or `--size` fails with bwrap's wording, so
  a typo cannot be mistaken for an applied setting.
- **unknown options** are rejected; options that exist in bwrap but cannot be
  emulated here are accepted and ignored (see the matrix above).
- `--opt=value` is *not* accepted, matching bwrap's exact-match parser. The
  `--backend=`/`--log=` forms are abwrap extensions and do not affect
  compatibility.

`tests/cli_compat.sh` asserts all of the above and is registered as the
`cli-compat` CTest case.

## Executables

Android dynamic ELF files normally use `/system/bin/linker` or `/system/bin/linker64`; `--android-base` exposes standard runtime paths. The kernel resolves `PT_INTERP` and absolute shebang interpreters before userland gets another pathname syscall, so a completely foreign rootfs whose interpreter exists only at a remapped virtual path is outside the current model. Invoking the interpreter explicitly remains a practical workaround.

## `/proc`

`--proc` implements a hybrid virtual procfs rather than a direct host bind. Root PID enumeration is limited to traced sandbox processes; the `task/<tid>/` subtree is folded onto the same handlers rather than passed through; path-bearing magic links are policy-checked; `maps/smaps`, mount views, and `TracerPid` are sanitized. CPU/memory/cgroup/network values are still host values visible to the Android app. PIDs are not renumbered. See `docs/PROCFS.md`.

## File descriptors

FDs >2 are closed before sandbox entry unless explicitly preserved. Existing FDs are capabilities: direct `read/write` remains possible because the caller deliberately handed the descriptor to the child. `/proc/self/fd/N` cannot be used to convert a hidden host-file FD into an unrestricted pathname. Reopening a visible FD respects the matched bind's RO/RW mode.

## Kernel-generated path semantics

`getcwd`, selected `readlink`, proc `maps/smaps`, and proc mount tables are virtualized. Other kernel interfaces that encode host topology but are not filesystem capabilities may still expose host-level identifiers (for example real PIDs, cgroup paths, inode/device numbers, or some fdinfo fields).
