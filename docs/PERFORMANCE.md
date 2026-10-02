# Performance model

The fast backend traps only filesystem/sandbox-sensitive syscalls. This creates two regimes:

- **process-start / pathname / metadata-heavy code:** ptrace round trips are measurable;
- **CPU-heavy / ordinary read-write / futex-heavy code:** most syscalls remain native after startup.

## Reference sanity measurement

A development x86_64 Linux release build of v0.1 measured:

| workload | native median | abwrap median |
|---|---:|---:|
| `/bin/true` launch | 0.525 ms | 3.434 ms |
| ~272 ms shell integer loop | 271.785 ms | 271.223 ms |

These are not Android claims. v0.2 adds proc virtualization, but ordinary workloads that do not access generated proc nodes still use the same selective syscall fast path.

Run the benchmark on the actual target device:

```bash
ABWRAP_BIN=build/abwrap python3 benchmarks/bench.py
```

## Cost sources

A trapped pathname syscall can require:

1. ptrace stop/wakeup;
2. pathname read from tracee memory;
3. virtual bind/symlink/proc resolution;
4. pathname write into tracee scratch memory;
5. resume.

Denied calls, `getcwd/readlink` output translation, and emulated proc links can require an exit stop. `maps/smaps/status` access also creates a sanitized snapshot; these are intentionally slower than direct proc reads because correctness/path isolation is prioritized for those diagnostic interfaces.

## Measured model (3.0.4, Termux/aarch64, seccomp backend)

Measured on a static binary issuing 2000 `newfstatat` calls through the sandbox:

- supervisor CPU per mediated syscall: **~3.5 us** (whole `handle_entry`);
- end-to-end cost per stop: **~60-115 us**;

so almost all of the per-stop cost is ptrace stop/wakeup latency on this device
(scheduler + Android security policy), not supervisor work. The same
measurement with an empty handler still costs ~30 us per stop.

For a dynamic binary the picture is dominated by the dynamic linker: the number
of mediated syscalls rises from ~215 to ~393 once the linker can actually read
`/linkerconfig/ld.config.txt`. Denying that file makes the sandbox *faster* and
is wrong; the extra work is the linker doing its job.

Implemented optimizations:

- the tracee memory transport probes the working channel once per process and
  reuses the `/proc/<pid>/mem` descriptor instead of opening it per chunk;
- short reads at a mapping boundary are treated as normal, not as a transport
  failure, so the channel is not re-probed mid-pathname;
- `PTRACE_SETREGSET` is skipped when the entry stop did not modify registers;
- identity rewrites (broad binds where host path == argument) skip the scratch
  memory write entirely;
- a 64-slot virtual-path resolution cache with O(1) epoch invalidation,
  invalidated only by syscalls that can change name resolution;
- `abw_policy_reverse()` avoids `realpath()` when the path is already resolved.

## Optimization direction

Remaining candidates: avoid the `realpath()` walk in `abw_policy_reverse()` for
fd-derived paths entirely by caching host->virt per dirfd, and short-lived
per-process caching of generated proc snapshots where freshness permits.
