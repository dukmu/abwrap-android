#!/usr/bin/env bash
# bwrap CLI compatibility regression.
#
# Covers the parts of the interface a caller script actually depends on:
# exit codes, argument validation, and that non-emulatable options are accepted
# rather than rejected. Option-coverage is asserted against the bwrap option
# list so a newly used bwrap flag cannot silently start failing here.
#
# Usage: tests/cli_compat.sh [path-to-abwrap]
set -uo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
AB=${1:-$ROOT/build-termux/abwrap}
BASH_BIN=${BASH_BIN:-${PREFIX:-/usr}/bin/bash}
ECHO_BIN=${ECHO_BIN:-${PREFIX:-/usr}/bin/echo}
[ -x "$AB" ] || AB=$ROOT/build/abwrap
if [ ! -x "$AB" ]; then
    echo "abwrap binary not found; pass it as the first argument" >&2
    exit 2
fi

PASS=0; FAIL=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# expect_rc <expected> <label> <args...>
expect_rc() {
    local want=$1 label=$2; shift 2
    "$AB" "$@" >"$tmp/out" 2>&1
    local got=$?
    if [ "$got" = "$want" ]; then
        PASS=$((PASS+1)); printf '  ok    %-38s rc=%s\n' "$label" "$got"
    else
        FAIL=$((FAIL+1)); printf '  FAIL  %-38s rc=%s want=%s\n' "$label" "$got" "$want"
        sed 's/^/          /' "$tmp/out" | head -3
    fi
}

echo "== exit codes (bwrap: 1 for fatal, 0 for --help/--version) =="
expect_rc 1 "unknown option"        --no-such-option -- "$ECHO_BIN" hi
expect_rc 1 "not-a-bwrap-option"    --ro-bind / / --share-user -- "$ECHO_BIN" hi
expect_rc 1 "not-a-bwrap-option2"   --ro-bind / / --sandbox-uid 0 -- "$ECHO_BIN" hi
expect_rc 1 "missing command"       --ro-bind / / --
expect_rc 1 "no arguments at all" ""
expect_rc 0 "--help"                --help
expect_rc 0 "--version"             --version
expect_rc 1 "bind source missing"   --ro-bind /definitely/missing /x -- "$ECHO_BIN" hi
expect_rc 1 "dangling --perms"      --ro-bind / / --perms 0700 -- "$ECHO_BIN" hi
expect_rc 1 "dangling --size"       --ro-bind / / --size 1048576 -- "$ECHO_BIN" hi
expect_rc 1 "invalid --bind-fd"     --ro-bind / / --bind-fd 999 /x -- "$ECHO_BIN" hi
expect_rc 1 "bad --backend"         --backend nope -- "$ECHO_BIN" hi
expect_rc 0 "command without --"    --ro-bind / / "$ECHO_BIN" hi
expect_rc 12 "child exit propagated" --ro-bind / / -- "$BASH_BIN" -c 'exit 12'

echo "== bwrap options that have no userspace equivalent must be accepted =="
skipped_noarg=(--unshare-all --unshare-user --unshare-user-try --unshare-pid
  --unshare-ipc --unshare-uts --unshare-cgroup --unshare-cgroup-try --unshare-net
  --share-net --disable-userns --assert-userns-disabled --as-pid-1
  --not-a-security-boundary --level-prefix)
for f in "${skipped_noarg[@]}"; do
    expect_rc 0 "$f" --ro-bind / / "$f" -- "$ECHO_BIN" hi
done
skipped_arg=(--cap-drop --cap-add --uid --gid --hostname --userns --userns2 --pidns
  --sync-fd --lock-file --file-label --exec-label --userns-block-fd
  --mqueue --overlay-src)
for f in "${skipped_arg[@]}"; do
    expect_rc 0 "$f" --ro-bind / / "$f" x -- "$ECHO_BIN" hi
done

echo "== implemented options =="
printf 'data' > "$tmp/d"
expect_rc 0 "--file"                --ro-bind / / --file 9 /f -- "$ECHO_BIN" hi 9<"$tmp/d"
expect_rc 0 "--bind-data"           --ro-bind / / --bind-data 9 /f -- "$ECHO_BIN" hi 9<"$tmp/d"
expect_rc 0 "--ro-bind-data"        --ro-bind / / --ro-bind-data 9 /f -- "$ECHO_BIN" hi 9<"$tmp/d"
expect_rc 0 "--perms + --file"      --ro-bind / / --perms 0600 --file 9 /f -- "$ECHO_BIN" hi 9<"$tmp/d"
expect_rc 0 "--tmpfs"               --ro-bind / / --tmpfs /t -- "$ECHO_BIN" hi
expect_rc 0 "--dir"                --ro-bind / / --dir /d2 -- "$ECHO_BIN" hi
mkdir -p "$tmp/dir"
expect_rc 0 "--bind-fd"             --ro-bind / / --bind-fd 9 /fd -- "$ECHO_BIN" hi 9<"$tmp/dir"
expect_rc 0 "--ro-bind-fd"          --ro-bind / / --ro-bind-fd 9 /fd -- "$ECHO_BIN" hi 9<"$tmp/dir"
expect_rc 0 "--symlink"             --ro-bind / / --symlink /bin /bl -- "$ECHO_BIN" hi
expect_rc 0 "--remount-ro"          --ro-bind / / --tmpfs /t --remount-ro /t -- "$ECHO_BIN" hi
expect_rc 0 "--chmod"               --ro-bind / / --tmpfs /t --chmod 0700 /t -- "$ECHO_BIN" hi
printf -- '--\0%s\0hi\0' "$ECHO_BIN" > "$tmp/args"
expect_rc 0 "--args FD"             --ro-bind / / --args 9 9<"$tmp/args"
expect_rc 0 "--proc"                --ro-bind / / --proc /proc -- "$ECHO_BIN" hi
expect_rc 0 "--clearenv/--setenv"   --ro-bind / / --clearenv --setenv A b -- "$ECHO_BIN" hi
expect_rc 0 "--die-with-parent"     --ro-bind / / --die-with-parent -- "$ECHO_BIN" hi
expect_rc 0 "--new-session"         --ro-bind / / --new-session -- "$ECHO_BIN" hi

echo "== error wording matches bwrap's conventions =="
# msg_is <regex> <label> <args...>
msg_is() {
    local re=$1 label=$2; shift 2
    local out
    out=$("$AB" "$@" 2>&1 >/dev/null | head -1)
    if printf '%s' "$out" | grep -Eq "$re"; then
        PASS=$((PASS+1)); printf '  ok    %-38s %s\n' "$label" "$out"
    else
        FAIL=$((FAIL+1)); printf '  FAIL  %-38s got: %s\n' "$label" "$out"
    fi
}
msg_is '^abwrap: Unknown option --nope$'        "Unknown option"        --nope
msg_is '^abwrap: --chdir takes one argument$'   "--chdir arity"         --chdir
msg_is '^abwrap: --setenv takes two arguments$' "--setenv arity"        --setenv
msg_is '^abwrap: --perms takes an argument$'    "--perms missing arg"   --perms
msg_is '^abwrap: --perms takes an octal argument <= 07777$' "--perms bad octal" --perms zz
msg_is '^abwrap: --size takes a non-zero number of bytes$'  "--size zero"       --size 0
msg_is '^abwrap: --bind takes two arguments$'   "--bind arity"          --bind /a
msg_is '^abwrap: --symlink takes two arguments$' "--symlink arity"      --symlink /a
msg_is '^abwrap: Invalid fd: 999$'              "--bind-fd bad fd"      --bind-fd 999 /x

echo "== missing command prints usage to stderr, like bwrap =="
"$AB" >"$tmp/o" 2>"$tmp/e"
rc=$?
if [ "$rc" = 1 ] && grep -q '^usage: ' "$tmp/e" && [ ! -s "$tmp/o" ]; then
    PASS=$((PASS+1)); echo "  ok    no args: usage on stderr, rc=1, stdout empty"
else
    FAIL=$((FAIL+1)); echo "  FAIL  no args: rc=$rc stdout=$(wc -c <"$tmp/o") stderr_head=$(head -1 "$tmp/e")"
fi

echo "== diagnostics are not duplicated or leaked =="
# count_stderr <label> <expected-lines> <args...>
count_stderr() {
    local want=$1 label=$2; shift 2
    local n
    n=$("$AB" "$@" 2>&1 >/dev/null | grep -c .)
    if [ "$n" = "$want" ]; then
        PASS=$((PASS+1)); printf '  ok    %-38s stderr lines=%s\n' "$label" "$n"
    else
        FAIL=$((FAIL+1)); printf '  FAIL  %-38s stderr lines=%s want=%s\n' "$label" "$n" "$want"
    fi
}
count_stderr 1 "fatal error reported once"   --no-such-option -- "$ECHO_BIN" hi
count_stderr 1 "dangling --perms once"       --ro-bind / / --perms 0700 -- "$ECHO_BIN" hi
count_stderr 0 "clean run silent on stderr"  --ro-bind / / -- "$ECHO_BIN" hi
count_stderr 0 "--verbose stays out of fd 2" --verbose --ro-bind / / -- "$ECHO_BIN" hi

# A fatal error after logging is configured must reach both sinks exactly once.
LOGF=$tmp/log.txt
"$AB" --log "$LOGF" --ro-bind /definitely/missing /x -- "$ECHO_BIN" hi >/dev/null 2>"$tmp/e"
errn=$(grep -c . "$tmp/e"); logn=$(grep -c . "$LOGF")
if [ "$errn" = 1 ] && [ "$logn" = 1 ]; then
    PASS=$((PASS+1)); echo "  ok    logged error: stderr=1 file=1"
else
    FAIL=$((FAIL+1)); echo "  FAIL  logged error: stderr=$errn file=$logn (want 1/1)"
fi

echo "== usage line matches bwrap's shape =="
"$AB" --help >"$tmp/help" 2>&1
if head -1 "$tmp/help" | grep -q 'usage: .*\[OPTIONS\.\.\.\] \[--\] COMMAND \[ARGS\.\.\.\]'; then
    PASS=$((PASS+1)); echo "  ok    usage line"
else
    FAIL=$((FAIL+1)); echo "  FAIL  usage line: $(head -1 "$tmp/help")"
fi

echo
echo "SUMMARY pass=$PASS fail=$FAIL"
[ "$FAIL" -eq 0 ]
