# Changelog

## 3.0.4

### Correctness
- **Fix the `ptrace` backend being unusable when nested in another seccomp sandbox.**
  Cancelling a syscall used the invalid number `-1`. That relies on an
  undisturbed `sys_call_table` lookup returning `ENOSYS`, which is false when
  an outer filter's default action is `SECCOMP_RET_TRAP`: the kernel delivered
  `SIGSYS` and every sandboxed process died with signal 31. The cancellation now
  substitutes an always-permitted, side-effect-free syscall and forces the
  result at the exit stop. All 15 previously failing `--backend ptrace`
  diagnostics cases now pass.
- **Fix `/proc/<pid>/task/<tid>/*` bypassing virtual procfs.** Those paths fell
  through to the real host procfs, leaking the host mount tables and the
  supervisor's `TracerPid`. Thread-qualified nodes now resolve through the same
  virtualisation handlers, restricted to the requesting thread group.
- **Fix `--symlink` being silently shadowed by a covering bind.** The declared
  link was only materialised in the synthetic root while path resolution
  preferred the equally-long bind prefix, so `--ro-bind / / --symlink ...` did
  nothing. Declared symlinks now take part in path walking.
- **Fix resolver denying traversable-but-unstatable directories.** Android
  allows traversal without `stat` (for example `/linkerconfig`). Failing the
  whole path at an intermediate component broke host read parity and made the
  dynamic linker print a false warning on every run.
- Fix the identity-rewrite fast path comparing the rewritten path against the
  *normalised* virtual path instead of the raw argument, so `/x/..` was left
  pointing at a host path that does not exist.
- `--state-dir` is no longer read from beyond `--`; the sandboxed program's own
  argv can no longer redirect the session directory.

### CLI compatibility with bwrap
- Fatal errors now exit `1` like bwrap instead of `128` (`128` means
  "terminated by a signal" and had been used for every argument error).
- A dangling `--perms` or `--size` is rejected with bwrap's wording rather than
  ignored, so a mistyped modifier cannot look like an applied setting.
- Implement `--bind-fd` and `--ro-bind-fd`; every other bwrap option is either
  implemented or accepted-and-skipped.
- Usage line now matches bwrap's shape (`usage: <argv0> [OPTIONS...] [--]
  COMMAND [ARGS...]`), with `--` marked optional as it actually is.
- Add `tests/cli_compat.sh` (registered as CTest `cli-compat`) covering exit
  codes, validation, option coverage and the usage line.

### Sandbox compatibility
- Implement previously rejected bwrap options: `--file`, `--bind-data`,
  `--ro-bind-data`, `--perms` (also on `--tmpfs`/`--dir`), `--remount-ro`,
  `--chmod`, `--args FD`, `--info-fd`, `--json-status-fd`, `--block-fd`,
  `--level-prefix`.
- Accept and silently skip further namespace/capability/label options
  (`--share-user`, `--userns-block-fd`, `--mqueue`, `--overlay*`,
  `--not-a-security-boundary`, ...) so one argument vector can be shared with
  bwrap; skips are reported at debug level only.
- `--die-with-parent` now matches its documented meaning (child dies when the
  supervisor *or the supervisor's parent* dies), reports failures instead of
  ignoring them, and warns when `PTRACE_O_EXITKILL` is unavailable.

### Diagnostics
- New leveled logger with its own sink (`--log FILE`, `$ABWRAP_LOG`, else
  `$TMPDIR/abwrap.log` with size rotation). The supervisor stops writing to the
  tracee's stderr once it starts, so sandbox messages can no longer be mistaken
  for program output; `--verbose` no longer floods fd 2 per syscall.

### Robustness
- Session directories are torn down on fatal errors and on SIGINT/SIGTERM/
  SIGHUP/SIGQUIT, and generated proc snapshots are reclaimed at exit. A
  previously observed 75-directory leak no longer reproduces.

### Structure
- Split the CLI (`cli.c`), logger (`log.c`) and syscall mediation table
  (`syscall_table.c` + `syscall_list.inc`) out of `main.c`/`tracer.c`. The
  seccomp filter is now generated from the same table the supervisor
  dispatches with, so the "trapped but unhandled" failure mode is gone.
- `fd_mode()` decides writability from policy invariants instead of matching
  the literal `internal/ephemeral` path.

### Performance
- Tracee memory transport: probe the working channel once per process, reuse the
  `/proc/<pid>/mem` descriptor, and treat short reads near a mapping boundary as
  normal instead of re-probing. `abw_policy_reverse()` avoids `realpath()` when
  the path is already resolved.
- Add a virtual-path resolution cache with O(1) epoch invalidation, invalidated
  only when a syscall can actually change name resolution.
- Skip `PTRACE_SETREGSET` when the register set was not modified.


## 3.0.3

- Fix Android/aarch64 syscall cancellation: when abwrap denies or emulates a syscall, it now updates the `NT_ARM_SYSTEM_CALL` ptrace regset in addition to the normal register set. On Android arm64, changing `x8` alone can leave the in-flight syscall active.
- Fix a serious false-denial condition exposed by Termux diagnostics: a raw write to an RO bind could really modify the host file while the tracee was given synthetic `EROFS`. Host-integrity checks now run immediately after denied operations.
- Fix Python `os.readlink('/proc/self/fd/N')` returning host-path bytes truncated to the virtual-path length. This had the same syscall-cancellation root cause.
- Treat Android `/` access as host-permission parity in device diagnostics. Termux app UIDs may legitimately receive `EACCES` from `ls /`; a separate `$PREFIX` RO bind is the positive directory-listing regression.
- Split the Python device workload into independent stdlib, filesystem, proc-fd, RW-bytecode, RO-bytecode, and subprocess cases, while retaining one aggregate script run.
- Add host-side integrity assertions for raw-syscall, Bash, and Python RO mutation tests so synthetic error returns cannot hide real writes.

## 3.0.2

- Fix Termux/non-root `EACCES` during automatic `/proc` virtualization. The private synthetic proc backing was created `0500` and then populated with child entries; this only worked in root-run host tests. It is now supervisor-private **and owner-writable** (`0700` directories / `0600` placeholders), while the virtual `/proc` rule remains read-only to the sandboxed process.
- Add a policy unit regression asserting that the private proc backing is writable by its owner.
- Make state-directory selection robust when `$HOME/.cache` cannot be created: explicit `--state-dir` still fails clearly, while implicit state falls back through `$TMPDIR`, `$HOME/.cache`, `/tmp`, and the current directory.
- Extend Termux diagnostics with UID/GID/umask and state-directory preflight information, without dumping environment variables.
- Add a non-root host regression runner so permission mistakes masked by root CI are caught before packaging.

## 3.0.1

- Fixed Termux/Android linker compatibility when a broad `--bind / /` or `--ro-bind / /` exposes host `/proc`: abwrap now automatically overlays the hybrid proc implementation when virtual `/proc` resolves to the real host procfs. This keeps `/proc/self/fd/N` tied to the tracee instead of accidentally resolving `self` in the supervisor.
- Preserved normal I/O semantics for already-existing device/FIFO/socket endpoints under a read-only bind, including writable `/dev/null` with `--ro-bind / /`; filesystem mutation remains read-only.
- Fixed ptrace-backend exec stop phase tracking.
- Made native C unit tests build on Termux/Android; policy tests use `$TMPDIR` instead of assuming `/tmp`, and Android uses the Bionic-compatible statfs header.
- Added `scripts/build-termux-native.sh` and one-command `scripts/termux-test.sh`.
- Added `tests/termux_diagnostics.sh`, which writes a sanitized, shareable log with CTest results, explicit seccomp/ptrace/auto backend cases, `/proc/self/fd` linker checks, root RO listing, raw-syscall RO enforcement, and common Bash/Python workloads.
- Added script-file workloads covering Bash pipelines/redirection/source/subshell/temp files and Python filesystem operations, stdlib extension imports, subprocess, `/proc/self/fd`, and RW/RO bytecode-cache behavior.

## 3.0.0

- Fixed Android/aarch64 tagged-pointer handling for traced pathname arguments. Remote addresses are canonicalized before `process_vm_*`, `/proc/<pid>/mem`, and ptrace fallback access.
- Added a three-stage remote-memory backend to tolerate Android kernel/SELinux variation without relaxing sandbox policy.
- Added explicit root-listing regressions for both `--bind / /` and `--ro-bind / /`.
- Added Python integration regressions: RW binds create `__pycache__`; RO binds remain importable and immutable.
- Kept directory enumeration read-only-safe; abwrap never denies `getdents*` merely because a bind is RO.
- Added `--dev-bind` and `--dev-bind-try` compatibility aliases.
- Compatibility no-op flags are silent by default; diagnostics move behind `--verbose`.
- Added Android/Termux device smoke suite and Android regression documentation.
- Retained hybrid virtual `/proc`, raw syscall mediation, seccomp-selective tracing with ptrace fallback, and the 0.2 hardening set.
- Integration suite expanded from 38 to 42 scenarios, plus architecture and policy unit tests.

## 0.2.0

- Added hybrid virtual `/proc` and proc magic-link handling.
- Hardened xattr/statfs/inotify/fallocate/clone escape surfaces.

## 0.1.0

- Initial userspace path sandbox with RO/RW bind policy and selective seccomp/ptrace backend.
