#!/bin/sh
# Runs commands side by side and is red when any of them is red (CI: several lab containers in one job).
#
#   sh scripts/parallel.sh COMMAND [COMMAND ...]
#
# Each argument is one command line for `sh -c`. Each runs as its own session and process group, with its own log file;
# when all have ended, each log is printed with the command and its exit code, in the order given. The exit code is 0
# only when every command exited 0, 1 when any did not (each exit code is taken from `wait` of its own process, never from
# a pipe: a failed worker cannot be hidden by the others), 2 for no command or an empty command string. A command that
# is killed by a signal is red.
# The logs are printed only at the end, when all commands have ended, not while they run: a long run shows nothing until
# then. An interrupt (Ctrl-C, TERM) ends the process groups that still run. Nothing is retried.
ulimit -f 1048576
set -u

if [ "$#" -eq 0 ]; then
    echo "parallel.sh: no command" >&2
    exit 2
fi

for cmd in "$@"; do
    if [ -z "$cmd" ]; then
        echo "parallel.sh: an empty command" >&2
        exit 2
    fi
done

work=$(mktemp -d "${TMPDIR:-/tmp}/parallel.XXXXXX") || exit 2
pids=""

stop_all() {
    # No `--` before the group: dash takes it for a signal name and fails, and the error is hidden here.
    for p in $pids; do kill -TERM "-$p" 2>/dev/null || true; done
    sleep 1
    for p in $pids; do kill -KILL "-$p" 2>/dev/null || true; done
}
on_signal() {
    echo "parallel.sh: interrupted, ending the commands" >&2
    stop_all
    exit 130
}
trap on_signal INT TERM HUP

# setsid makes the process its own group leader (pid = group id); a job started with `&` has SIGINT and SIGQUIT ignored
# and that stays through exec, so both are set back.
n=0
for cmd in "$@"; do
    n=$((n + 1))
    printf '%s\n' "$cmd" >"$work/cmd-$n"
    python3 -I -c 'import os, signal, sys; os.setsid(); [signal.signal(s, signal.SIG_DFL) for s in (2, 3)]; os.execvp("sh", ["sh", "-c", sys.argv[1]])' \
        "$cmd" >"$work/log-$n" 2>&1 &
    pids="$pids $!"
done

bad=0
i=0
for p in $pids; do
    i=$((i + 1))
    code=0
    wait "$p" || code=$?
    echo "$code" >"$work/rc-$i"
    [ "$code" -eq 0 ] || bad=$((bad + 1))
done
trap - INT TERM HUP

i=1
while [ "$i" -le "$n" ]; do
    echo "=== parallel.sh: command $i (exit $(cat "$work/rc-$i")): $(cat "$work/cmd-$i")"
    cat "$work/log-$i"
    i=$((i + 1))
done
echo "parallel.sh: $n commands, $bad red"
rm -rf "$work"
[ "$bad" -eq 0 ] || exit 1
