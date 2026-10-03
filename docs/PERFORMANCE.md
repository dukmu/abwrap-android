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

These are not Android claims, and they are the only numbers here that come from
a different machine; everything below is measured on the Android reference
device. v0.2 adds proc virtualization, but ordinary workloads that do not access
generated proc nodes still use the same selective syscall fast path.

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

Steps 1 and 5 dominate; steps 2-4 together are a few microseconds (see the
supervisor-internal figure below). Denied calls, `getcwd/readlink` output
translation, and emulated proc links can require an exit stop — which is a whole
second stop/wakeup round trip, not a small addition. `maps/smaps/status` access
also creates a sanitized snapshot; these are intentionally slower than direct
proc reads because correctness/path isolation is prioritized for those
diagnostic interfaces.

## Measured model (3.0.4, Termux/aarch64)

### Method, and why the numbers look odd

A static aarch64 binary issues exactly 2000 `newfstatat` calls against a known
path, then exits with a status that distinguishes "all calls succeeded" from
"some failed". That exit status matters: it is the only way to be sure which
branch of the supervisor was exercised.

Variants are run round-robin with the order reversed on alternate rounds, and
both child-CPU time and wall time are recorded. A round is only accepted when
the two agree; **only ratios measured inside one such session are comparable**,
because this device lands on a different frequency point from session to session
(the same identity case has been observed at 27.5, 33.5, 44.8 and 58.2 us per
call across separate sessions — a factor of two spread). Any single absolute
figure quoted without its session context is meaningless.

Three traps found while measuring, recorded so they are not repeated:

- **A workload whose path does not exist measures the *denial* path**, not the
  pass path. The denial path adds a syscall-exit stop to inject the error, so
  it is the most expensive case, and using it as "the normal cost" is wrong.
- **The denial path uses two stops per call, the pass path one.** Dividing a
  denial measurement by the call count instead of the stop count understates
  the per-stop cost by half.
- Paths that are symlinks (e.g. `/etc` -> `/system/etc`) change the number of
  internal resolutions and should not be used for a controlled comparison.

### Cost per intercepted syscall

Payload: 2000 `newfstatat` calls on a real, non-symlink path. `identity` means
the host path equals the caller's path (nothing to rewrite); `mapped` means the
caller's path resolves to a different host path through a bind (a rewrite is
required). Two independent sessions, each fully round-robin and CPU/wall
checked:

| path | session A, us/call | session B, us/call | ptrace / seccomp |
|---|---:|---:|---:|
| native (no sandbox) | 0.04 - 0.17 | 0.04 - 1.11 | — |
| seccomp, pass, identity | 33.5 | 44.8 | — |
| seccomp, pass, mapped | 30.6 | 52.5 | — |
| seccomp, deny (ENOENT injected) | 77.0 | 133.7 | — |
| ptrace, pass, identity | 85.1 | 102.6 | 2.54x / 2.29x |
| ptrace, pass, mapped | 88.0 | 109.4 | 2.87x / 2.08x |
| ptrace, deny | 68.5 | 153.0 | 0.89x / 1.49x |

Conclusions that held across both sessions:

- native cost is negligible (well under 1 us per call);
- **seccomp is roughly 2.3-2.5x cheaper than ptrace per pass-path call**, and
  this ratio reproduced in both sessions. The mechanism is the reason: with
  `SECCOMP_RET_TRACE` only the entry stop is needed, whereas the
  `PTRACE_SYSCALL` backend stops on entry *and* exit of every call;
- **the denial path costs 2.3-2.9x the pass path under seccomp**, which matches
  its extra syscall-exit stop;
- **rewriting the pathname against a mapped bind is indistinguishable from the
  identity case** at this precision. The one extra write into tracee memory is
  negligible next to a ~33-45 us stop, so the identity fast path is a
  correctness convenience, not a performance lever;
- the ptrace denial figures disagree between sessions (68.5 vs 153.0) and are
  not explained by the mechanism, which predicts parity with the pass path.
  **They are not trustworthy and no conclusion is drawn from them.**

### Where the time goes

The supervisor's own logic is **~3.5 us per mediated syscall**, measured with
instrumentation around `handle_entry` (a measurement independent of the stop
mechanism). The rest — tens of microseconds — is kernel stop/wakeup and
scheduling.

That is the load-bearing fact for optimisation: **improving supervisor code has
a ceiling of roughly 10%, and realistically less.** The cost is in the stop
mechanism, not in abwrap's parsing, resolution or rewriting.

Note which of the optimizations below are actually load-bearing under that
model: the transport and cache changes reduce the ~3.5 us of supervisor work,
while skipping `PTRACE_SETREGSET` and the identity write avoid *extra syscalls
and memory traffic per stop*, which is a larger effect. The measured difference
between the identity and rewrite paths above is nonetheless inside the noise,
so none of these is separately quantified here.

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

## Stopping the tracee more cheaply (not implemented)

Because nearly all of the tens of microseconds per stop is kernel stop/wakeup
cost rather than supervisor logic (see above), the only route with large
headroom is to change the stop mechanism itself: `SECCOMP_RET_USER_NOTIF`
replaces the ptrace stop with a request delivered on a file descriptor.

Feasibility and cost were probed on the reference device (Linux 6.6, Android 16):

- `SECCOMP_RET_USER_NOTIF` + `SECCOMP_FILTER_FLAG_NEW_LISTENER`: available;
- `SECCOMP_IOCTL_NOTIF_RECV` / `NOTIF_SEND` with
  `SECCOMP_USER_NOTIF_FLAG_CONTINUE`: available;
- `SECCOMP_IOCTL_NOTIF_ADDFD` (inject an fd the supervisor opened into the
  tracee): available — verified end to end.

Cost, measured by alternating the two mechanisms and taking the minimum of
several rounds (ratios are trustworthy even when the machine is loaded, because
both sides see the same conditions):

| comparison | measured ratio |
|---|---|
| ptrace stop vs user-notification round trip | 1.87x, 2.38x, 2.80x (three independent runs) |

So the mechanism is materially cheaper, but the absolute benefit for abwrap is
**not yet measured** and no claim is made here.

The important caveat: a notification **cannot rewrite syscall arguments**. The
response carries only `id`, `val`, `error` and `flags` — there is no `args[]`
field. abwrap's whole design is "rewrite the tracee's pathname, then let the
kernel run the syscall", so adopting notifications means switching to
*simulating* the call: the supervisor performs the operation on the rewritten
host path itself and injects the result (fd via `NOTIF_ADDFD`, or a rewritten
return buffer for `stat`/`readlink`). The `/proc` layer already works this way,
so the model is not new to the codebase, but it has to be reproduced faithfully
for every mediated syscall, where each mistake is a correctness or isolation
bug. A cross-backend consistency test (identical errno, result and host-side
effects under both mechanisms) is a prerequisite.

A hybrid is the sensible shape: identity mappings — the common case under a
broad `--ro-bind / /` — can be answered with `CONTINUE` and no simulation at
all, and only the paths that genuinely need rewriting pay for simulation.

One further constraint: when several seccomp filters are stacked the kernel
takes the most restrictive action, so an outer filter that returns
`SECCOMP_RET_TRAP` for a syscall overrides our `USER_NOTIF` for that syscall.
This is the same nesting hazard as the syscall-cancellation bug fixed in 3.0.4.

## Optimization direction

Remaining candidates: avoid the `realpath()` walk in `abw_policy_reverse()` for
fd-derived paths entirely by caching host->virt per dirfd, and short-lived
per-process caching of generated proc snapshots where freshness permits.
