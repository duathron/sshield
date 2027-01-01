#!/bin/sh
# Full local lab run, the last step of a part before the merge.
#
#   sh lab/full.sh PART              run everything and write lab/results/PART.json
#   sh lab/full.sh --preflight PART  only the checks before the start (clean tree, tmux/vim/less, free space, CPU wait)
#
# Order: macOS first (cargo build, then run.py with --target ssh and --target shld, J2 with 50 runs, matrix.py and
# screens.py with --server loopback), then the container (docker build, the Linux binary by lab/build-linux.sh, the
# same runs with --server inetd, --network none, source mounted read-only). Never both at the same time. Then the host
# lab (lab/hostlab.py): the images (hosts-build, the only step besides the Linux build that uses the network), the real
# systems (hosts, H1) and what a session leaves on the host (residue, R1) beside each other, each with fewer workers,
# the login time (latency, L1), which measures time and runs alone, then N1 in the container (network: no socket call
# of the tool but AF_UNIX) and at last L2 (throughput: 200 MB through a local sshd), which measures time too and runs
# alone. The names of the steps and their order are in lab/result.py (STEPS). The screens step on the Mac needs tmux,
# vim and less: the preflight refuses without them and names the tool. The host lab needs docker; its data goes to
# `sshield-hosts` in $TMPDIR.
# Refuses to start with uncommitted changes (modified, staged or untracked files; ignored files do not count)
# and with less than 50 GiB free. It takes the tree hash before the first step; if the tree is not clean and the
# same after the last step, it writes no result and exits 1. If the CPU wait script exists it runs first; it is looked up at
# $SHIELD_WAIT_CPU; without that variable it says so and goes on.
#
# Environment (all optional):
#   SHIELD_LOG_DIR      logs of the steps, default $HOME/.cache/sshield-lab (outside the repo)
#   SHIELD_RESULT_DIR   where PART.json is written, default lab/results. For test and proof runs only, so that a
#                       trial run leaves no file in the working tree. The committed result is made with the default.
#   SHIELD_FREE_GIB     replaces the measured free space (tests of the refusal)
#   SHIELD_WAIT_CPU     path of the CPU wait script
#   SHIELD_PYTHON       python for the lab, default python3 (3.12 or newer)
set -eu

MIN_GIB=50

die() {
    echo "full.sh: $*" >&2
    exit "${2:-1}"
}

preflight_only=0
if [ "${1:-}" = "--preflight" ]; then
    preflight_only=1
    shift
fi
part=${1:-}
case "$part" in
"" | *[!A-Za-z0-9_-]* | [!A-Za-z0-9]*) die "usage: sh lab/full.sh [--preflight] PART (letters, digits, - and _)" 2 ;;
esac

cd "$(dirname "$0")/.."
repo=$(pwd)
logdir=${SHIELD_LOG_DIR:-$HOME/.cache/sshield-lab}
resdir=${SHIELD_RESULT_DIR:-$repo/lab/results}
py=${SHIELD_PYTHON:-python3}

if [ -n "$(git -c core.fsmonitor=false status --porcelain)" ]; then
    die "uncommitted changes (modified, staged or untracked files); commit or ignore them first"
fi

# The macOS binary is target/debug/shld, built by the first step; a SHLD_BIN of the caller must not point elsewhere.
unset SHLD_BIN

for tool in tmux vim less; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is not installed (the screen comparison on this machine needs tmux, vim and less)"
done

mkdir -p "$logdir"
if [ -n "${SHIELD_FREE_GIB:-}" ]; then
    free=$SHIELD_FREE_GIB
else
    free=$(df -Pk "$logdir" | awk 'NR==2 { print int($4 / 1048576) }')
fi
case "$free" in
"" | *[!0-9]*) die "free space unreadable: '$free'" ;;
esac
if [ "$free" -lt "$MIN_GIB" ]; then
    die "free space is ${free} GiB, at least $MIN_GIB GiB needed"
fi

wait_cpu=${SHIELD_WAIT_CPU:-}
if [ -n "$wait_cpu" ] && [ -f "$wait_cpu" ]; then
    echo "full.sh: waiting for CPU headroom"
    sh "$wait_cpu"
else
    echo "full.sh: no wait script, going on"
fi

if [ "$preflight_only" = 1 ]; then
    echo "full.sh: preflight ok"
    exit 0
fi

bg_pids=""
trap 'kill $bg_pids 2>/dev/null; echo "full.sh: interrupted" >&2; exit 130' INT TERM

# The hash of the tree that the steps test, taken before the first step; the result records this one.
tree_before=$("$py" -I lab/result.py tree)

stamp=$(date +%Y%m%d-%H%M%S)
rundir="$logdir/$part-$stamp"
mkdir -p "$rundir"
: >"$rundir/steps.txt"
failed=0

# The step names come from lab/result.py (STEPS), the one place that defines them; `result.py check` accepts only
# this list. A name that is not in it stops the run before the step starts.
step_names=$("$py" -I lab/result.py steps)

check_step_name() {
    case "
$step_names
" in
    *"
$1
"*) ;;
    *) die "step $1 is not in the list of lab/result.py" ;;
    esac
}

run_step() {
    name=$1
    shift
    check_step_name "$name"
    echo "full.sh: step $name"
    start=$(date +%s)
    code=0
    "$@" >"$rundir/$name.log" 2>&1 || code=$?
    echo "full.sh: step $name exit $code, $(($(date +%s) - start)) s"
    echo "$name:$code:$rundir/$name.log" >>"$rundir/steps.txt"
    [ "$code" -eq 0 ] || failed=1
}

# A step that runs beside the next ones; `await_steps` waits for them and records them in the order it is given.
start_step() {
    name=$1
    shift
    check_step_name "$name"
    echo "full.sh: step $name (beside the next)"
    (
        start=$(date +%s)
        code=0
        "$@" >"$rundir/$name.log" 2>&1 || code=$?
        echo "$code $(($(date +%s) - start))" >"$rundir/$name.result"
    ) &
    bg_pids="$bg_pids $!"
}

await_steps() {
    for pid in $bg_pids; do
        wait "$pid" || true
    done
    bg_pids=""
    for name in "$@"; do
        code=1
        secs=0
        read -r code secs <"$rundir/$name.result" || true
        echo "full.sh: step $name exit $code, $secs s"
        echo "$name:$code:$rundir/$name.log" >>"$rundir/steps.txt"
        [ "$code" -eq 0 ] || failed=1
    done
}

docker_run() {
    docker run --rm --network none -v "$repo":/work:ro -w /work -e PYTHONDONTWRITEBYTECODE=1 \
        -e SHLD_BIN=/work/target/linux/shld sshield-lab "$@"
}

run_step mac-build cargo build --locked
run_step mac-run "$py" lab/run.py --server loopback --target ssh
run_step mac-forced "$py" lab/run.py --server loopback --target ssh-forced
run_step mac-matrix "$py" lab/matrix.py --server loopback
run_step mac-shld-run "$py" lab/run.py --server loopback --target shld
run_step mac-shld-repeat "$py" lab/run.py --server loopback --target shld --repeat 50
run_step mac-screens "$py" lab/screens.py --server loopback --target shld
run_step linux-build docker build -t sshield-lab -f lab/Dockerfile lab
run_step linux-shld-build sh lab/build-linux.sh
run_step linux-run docker_run python3 lab/run.py --server inetd --target ssh
run_step linux-forced docker_run python3 lab/run.py --server inetd --target ssh-forced
run_step linux-matrix docker_run python3 lab/matrix.py --server inetd
run_step linux-shld-run docker_run python3 lab/run.py --server inetd --target shld
run_step linux-shld-repeat docker_run python3 lab/run.py --server inetd --target shld --repeat 50
run_step linux-screens docker_run python3 lab/screens.py --server inetd --target shld
run_step hosts-build "$py" lab/hosts.py --build-only
start_step hosts "$py" lab/hosts.py --parallel 3
start_step residue "$py" lab/residue.py --parallel 2
await_steps hosts residue
run_step latency "$py" lab/latency.py
run_step network docker_run python3 -m pytest -p no:cacheprovider --timeout=120 lab/tests/test_network.py
run_step throughput-build cargo build --release --locked
run_step throughput "$py" lab/throughput.py

# The steps ran for minutes: a commit, `git add` or edit in that time means the result would describe a tree that no
# step tested.
if [ -n "$(git -c core.fsmonitor=false status --porcelain)" ] || [ "$("$py" -I lab/result.py tree)" != "$tree_before" ]; then
    die "the tree changed during the run, no result written; logs in $rundir"
fi

if [ "$failed" -ne 0 ]; then
    die "a step failed, no result written; logs in $rundir"
fi

set --
while IFS= read -r line; do
    set -- "$@" --step "$line"
done <"$rundir/steps.txt"
"$py" -I lab/result.py write "$part" --out "$resdir" --tree "$tree_before" "$@"
"$py" -I lab/result.py check "$part" --results-dir "$resdir"
echo "full.sh: done, $resdir/$part.json written; logs in $rundir"
