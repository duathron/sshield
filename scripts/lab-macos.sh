#!/bin/sh
# The lab tests on this Mac the way the macOS job of CI runs them.
#
#   sh scripts/lab-macos.sh [--slow] [TEST_FILE ...]
#
# Without arguments: every file of lab/tests, in parallel shards made by lab/shard.py (each file in exactly one shard;
# checked here), each shard with its own pytest process, junit file and temp folder, `--timeout=30` as in CI and no
# `tmux` in PATH (the runner of CI has none: the screen tests skip there). Measured: one such process needs about as
# long for the 342 tests of the third CI shard as CI does (306 s here, 318 s in CI), so a full run of 3 shards is CI
# speed, a few minutes.
# With files: only those, dealt to the shards one by one.
# --slow: every shard runs under `taskpolicy -b` (background priority: on Apple silicon only the efficiency cores, about
# 8 times slower than CI) with one shard per efficiency core. For a new or changed test, run it 20 times that way. A
# full run that way takes more than half an hour.
# Ends with a summary; exit code 1 when a shard is red or ran no test, 2 when the run could not start.
#
# Environment: SHARDS (default 3; with --slow the number of efficiency cores, 2 on most Apple-silicon Macs; the macOS
# test job of CI sets its own). ONLY=shared runs the shards without the files that need the machine alone, ONLY=exclusive
# only those files (the two legs of the macOS test job of CI, each on a machine of its own).
# KEEP=1 keeps the work folder (logs, junit files) also when everything is green. PYTEST_ARGS adds arguments to each
# pytest call. An interrupt (Ctrl-C, TERM) ends the process groups of the shards that still run and the processes below
# them, nothing else. A process that left its shard completely (its own session, parent 1: a daemon such as an `sshd`
# that detached) is not below it any more and survives an interrupt. Not made: the host name and the prompt of the CI
# machine.
ulimit -f 1048576
set -eu

cd "$(dirname "$0")/.."
repo=$(pwd)

slow=""
if [ "${1:-}" = --slow ]; then
    slow=1
    shift
fi
if [ "$(uname -s)" != Darwin ] || { [ -n "$slow" ] && ! command -v taskpolicy >/dev/null 2>&1; }; then
    echo "lab-macos.sh: needs macOS (and taskpolicy for --slow)" >&2
    exit 2
fi

if [ -n "$slow" ]; then
    shards=${SHARDS:-$(sysctl -n hw.perflevel1.physicalcpu 2>/dev/null || echo 2)}
    policy="taskpolicy -b"
else
    shards=${SHARDS:-3}
    policy=""
fi
only=${ONLY:-all}
case $only in all | shared | exclusive) ;; *)
    echo "lab-macos.sh: ONLY must be shared or exclusive" >&2
    exit 2
    ;;
esac
case $shards in '' | *[!0-9]* | 0)
    echo "lab-macos.sh: SHARDS must be a positive number" >&2
    exit 2
    ;;
esac

# The work folder: short path (the sockets of the tests have a limit of about 100 characters), made by this run only.
work=$(mktemp -d /tmp/shl-lab.XXXXXX)
pids=""

# The pids of every process below the shards (children, grandchildren), one per line: a test may start a program in its
# own session (an `sshd`), which the group kill does not reach; it is looked up before anything is signalled.
below_shards() {
    ps -axo pid=,ppid= | awk -v roots="$pids" '
        BEGIN { n = split(roots, r, " "); for (i = 1; i <= n; i++) keep[r[i]] = 1 }
        { id[NR] = $1; parent[$1] = $2 }
        END {
            do { changed = 0
                for (i = 1; i <= NR; i++)
                    if (!(id[i] in keep) && (parent[id[i]] in keep)) { keep[id[i]] = 1; changed = 1 }
            } while (changed)
            for (k in keep) print k
        }'
}

stop_shards() {
    # Only what belongs to the shards of this run: their process groups (each shard is started as its own group), and the
    # processes found below them before the first signal.
    found=$(below_shards)
    for p in $pids; do kill -TERM -- "-$p" 2>/dev/null || true; done
    sleep 2
    for p in $pids; do kill -KILL -- "-$p" 2>/dev/null || true; done
    for p in $found; do kill -KILL "$p" 2>/dev/null || true; done
}
on_signal() {
    echo "lab-macos.sh: interrupted, ending the shards" >&2
    stop_shards
    exit 130
}
trap on_signal INT TERM HUP

# A PATH without tmux: each directory that holds a `tmux` is mirrored by links to everything else in it.
n=0
newpath=""
oldifs=$IFS
IFS=:
for dir in $PATH; do
    if [ -n "$dir" ] && [ -x "$dir/tmux" ]; then
        n=$((n + 1))
        mkdir -p "$work/bin/$n"
        for f in "$dir"/*; do
            [ "${f##*/}" = tmux ] || ln -s "$f" "$work/bin/$n/${f##*/}" 2>/dev/null || true
        done
        dir=$work/bin/$n
    fi
    newpath=${newpath:+$newpath:}$dir
done
IFS=$oldifs
PATH=$newpath
export PATH
if command -v tmux >/dev/null 2>&1; then
    echo "lab-macos.sh: tmux is still in PATH" >&2
    exit 2
fi

echo "lab-macos.sh: uv sync, cargo build (as the job of CI does)"
# Each step into a log of the work folder with its own exit check: a pipe into `tail` would give the exit code of `tail`
# and a failed build would end in OK against the old binary.
step() {
    name=$1
    shift
    if ! "$@" >"$work/$name.log" 2>&1; then
        tail -n 15 "$work/$name.log" >&2
        echo "lab-macos.sh: $name failed (log: $work/$name.log)" >&2
        exit 2
    fi
}
step uv-sync uv sync --locked
step cargo-build cargo build --locked
tail -n 1 "$work/cargo-build.log"
py=$repo/.venv/bin/python

# The files of each shard. Files that look at the process table of the whole machine (lab/shard.py, EXCLUSIVE, the one
# list) cannot run next to the other shards: on CI every job has a machine of its own. Measured: next to the others, 10 of
# their tests were red. They run alone, after the shards, as the shard number $last. Without arguments the shards get
# the other files of lab/tests (lab/shard.py --only shared, with the weights of macOS) and the last one the exclusive
# files; with files given, they are dealt one by one and the exclusive ones among them move to the last.
last=$((shards + 1))
: >"$work/files-$last"
if [ "$#" -eq 0 ]; then
    k=1
    while [ "$k" -le "$shards" ]; do
        python3 -I lab/shard.py "$k/$shards" --only shared --system macos >"$work/files-$k" || {
            echo "lab-macos.sh: lab/shard.py failed for shard $k/$shards" >&2
            exit 2
        }
        k=$((k + 1))
    done
    python3 -I lab/shard.py 1/1 --only exclusive >"$work/files-$last" || {
        echo "lab-macos.sh: lab/shard.py failed for the exclusive files" >&2
        exit 2
    }
    # Each test file in exactly one shard: the lists together are the files of the folder, with no name twice.
    ls lab/tests/test_*.py lab/tests/*_test.py 2>/dev/null | sed 's|.*/||' | sort -u >"$work/expected"
    cat "$work"/files-* | sed 's|.*/||' | sort >"$work/dealt"
    if ! cmp -s "$work/expected" "$work/dealt"; then
        echo "lab-macos.sh: the shards do not cover the test files exactly once" >&2
        diff "$work/expected" "$work/dealt" >&2 || true
        exit 2
    fi
else
    [ "$#" -lt "$shards" ] && shards=$#
    last=$((shards + 1))
    : >"$work/files-$last"
    k=1
    while [ "$k" -le "$shards" ]; do
        : >"$work/files-$k"
        k=$((k + 1))
    done
    i=0
    for f in "$@"; do
        if [ ! -f "$f" ]; then
            echo "lab-macos.sh: no such file: $f" >&2
            exit 2
        fi
        echo "$f" >>"$work/files-$((i % shards + 1))"
        i=$((i + 1))
    done
    exclusive=$(python3 -I lab/shard.py 1/1 --only exclusive | sed 's|.*/||' | tr '\n' ' ')
    k=1
    while [ "$k" -le "$shards" ]; do
        : >"$work/files-$k.new"
        for f in $(cat "$work/files-$k"); do
            case " $exclusive " in
            *" ${f##*/} "*) echo "$f" >>"$work/files-$last" ;;
            *) echo "$f" >>"$work/files-$k.new" ;;
            esac
        done
        mv "$work/files-$k.new" "$work/files-$k"
        k=$((k + 1))
    done
fi
# ONLY=shared or ONLY=exclusive (the two macOS test jobs of CI): the other group is dealt, checked and then not run.
case $only in
shared) : >"$work/files-$last" ;;
exclusive)
    k=1
    while [ "$k" -le "$shards" ]; do
        : >"$work/files-$k"
        k=$((k + 1))
    done
    ;;
esac

echo "lab-macos.sh: $shards shards, then the files that need the machine alone, work folder $work"
begin=$(date +%s)
# Each shard is its own session and process group (setsid, then exec: the pid of the job is the group), so that an
# interrupt ends exactly the processes of the shards of this run and nothing else. A job that the shell starts with `&`
# has SIGINT and SIGQUIT ignored, and an ignored signal stays ignored through `exec`: the launcher sets both back, or
# every test that sends Ctrl-C to a process of the test would see nothing happen.
launch() {
    mkdir -p "$work/tmp-$1"
    files=$(cat "$work/files-$1")
    (
        TMPDIR=$work/tmp-$1
        export TMPDIR PYTHONDONTWRITEBYTECODE=1
        # shellcheck disable=SC2086  # $policy, the file names (no blank) and PYTEST_ARGS is a list of words on purpose
        exec python3 -I -c 'import os, signal, sys; os.setsid(); [signal.signal(n, signal.SIG_DFL) for n in (2, 3)]; os.execvp(sys.argv[1], sys.argv[1:])' \
            $policy "$py" -m pytest -p no:cacheprovider --timeout=30 -v -rfE --junitxml="$work/junit-$1.xml" \
            ${PYTEST_ARGS:-} $files
    ) >"$work/shard-$1.log" 2>&1 &
    pids="$pids $!"
    echo "$1" >"$work/who-$!" # which shard this pid is: a skipped (empty) shard makes the order differ from the numbers
}
# Wait for the shards that were launched and keep their exit codes, each under the number of its shard.
settle() {
    for p in $pids; do
        n=$(cat "$work/who-$p")
        if wait "$p"; then echo 0 >"$work/rc-$n"; else echo $? >"$work/rc-$n"; fi
        # Out of the list as soon as it was waited for: an interrupt signals only what still runs (the pid of a shard
        # that was waited for may be given to another process).
        rest=""
        for q in $pids; do [ "$q" = "$p" ] || rest="$rest $q"; done
        pids=$rest
    done
}
k=1
while [ "$k" -le "$shards" ]; do
    if [ -s "$work/files-$k" ]; then launch "$k"; else echo 0 >"$work/rc-$k"; : >"$work/junit-$k.skip"; fi
    k=$((k + 1))
done
settle
if [ -s "$work/files-$last" ]; then
    launch "$last"
    settle
fi
trap - INT TERM HUP
seconds=$(($(date +%s) - begin))

bad=0
total=0
skipped=0
k=1
while [ "$k" -le "$last" ]; do
    [ -f "$work/junit-$k.skip" ] && { k=$((k + 1)); continue; }
    [ -s "$work/files-$k" ] || { k=$((k + 1)); continue; } # the shard for the files that need the machine alone: none
    if [ ! -f "$work/rc-$k" ]; then
        echo "shard $k: RED (no result)"
        bad=$((bad + 1))
        k=$((k + 1))
        continue
    fi
    rc=$(cat "$work/rc-$k")
    # junit_count exits 1 for zero tests or a failure; its first stdout line has the counts, its stderr says why.
    line=$(python3 -I scripts/junit_count.py "$work/junit-$k.xml" 2>"$work/count-$k.err") || true
    [ -n "$line" ] || line=$(head -n 1 "$work/count-$k.err")
    if python3 -I scripts/junit_count.py "$work/junit-$k.xml" >/dev/null 2>&1 && [ "$rc" -eq 0 ]; then
        state=ok
    else
        state=RED
        bad=$((bad + 1))
    fi
    echo "shard $k: $state (pytest exit $rc) $line"
    # The end of the log of a red shard: the job of CI has no other way to show why.
    [ "$state" = ok ] || tail -n 60 "$work/shard-$k.log"
    t=$(echo "$line" | sed -n 's/^junit: tests=\([0-9]*\) skipped=\([0-9]*\).*/\1 \2/p')
    if [ -n "$t" ]; then
        total=$((total + ${t% *}))
        skipped=$((skipped + ${t#* }))
    fi
    k=$((k + 1))
done
if [ "$bad" -gt 0 ]; then
    echo "--- red tests"
    grep -h '^\(FAILED\|ERROR\) ' "$work"/shard-*.log || echo "(none named: see the logs)"
fi
echo "lab-macos.sh: $total tests, $skipped skipped, $bad shards red, $seconds s"
if [ "$total" -eq 0 ]; then
    echo "lab-macos.sh: no test ran at all" >&2
    bad=$((bad + 1))
fi
if [ "$bad" -gt 0 ]; then
    echo "lab-macos.sh: FAILED; logs and junit files in $work"
    exit 1
fi
if [ -n "${KEEP:-}" ]; then
    echo "lab-macos.sh: OK; work folder kept: $work"
else
    rm -rf "$work"
    echo "lab-macos.sh: OK"
fi
