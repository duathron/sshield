#!/bin/sh
# The lab container runs of the Linux jobs of CI, each a separate command so that a job can start several at once
# (scripts/parallel.sh): every container has its own process table, so they do not disturb each other.
#
#   sh scripts/ci-linux.sh shard K/N    the lab tests of shard K of N (lab/shard.py, all files, each in one shard)
#   sh scripts/ci-linux.sh matrix       lab/matrix.py against every stand-in (the long one)
#   sh scripts/ci-linux.sh runs         lab/run.py against ssh, ssh-forced and shld (J2 ten times), lab/screens.py
#
# Needs the image `sshield-lab` (docker build -t sshield-lab -f lab/Dockerfile lab) and target/linux/shld
# (sh lab/build-linux.sh), as the job of CI builds them. The containers run with `--network none` and the source mounted
# read-only. Any step that is red ends the command with its exit code. PYTEST_ARGS adds arguments to pytest (shard).
ulimit -f 1048576
set -eu

cd "$(dirname "$0")/.."

lab() {
    docker run --rm --network none -v "$PWD":/work:ro -w /work -e PYTHONDONTWRITEBYTECODE=1 \
        -e SHLD_BIN=/work/target/linux/shld sshield-lab "$@"
}

case "${1:-}" in
shard)
    spec=${2:?usage: ci-linux.sh shard K/N}
    # The file list of the shard is made inside the container; a failed list stops the step before pytest could run
    # something else. The junit count turns a test module that ends the process with exit 0 into a red step. The null
    # control of lab/tests/test_session_killed.py is the second binary.
    # /small is a tmpfs of 3 MB for the tests of a full disk (lab/tests/test_record.py); with SHLD_REQUIRE_SMALL_DISK a
    # test that finds none is red, not skipped.
    docker run --rm --network none -v "$PWD":/work:ro -w /work -e PYTHONDONTWRITEBYTECODE=1 \
        --tmpfs /small:size=3m -e SHLD_SMALL_DISK=/small -e SHLD_REQUIRE_SMALL_DISK=1 \
        -e SHLD_BIN=/work/target/linux/shld -e SHARD="$spec" -e PYTEST_ARGS="${PYTEST_ARGS:-}" \
        -e SHLD_NULL_BIN=/work/target/linux-null/shld sshield-lab sh -c '
        set -eu
        files=$(python3 -I lab/shard.py "$SHARD")
        python3 -m pytest -p no:cacheprovider --timeout=30 --junitxml=/tmp/junit.xml $PYTEST_ARGS $files
        python3 -I scripts/junit_count.py /tmp/junit.xml'
    ;;
matrix)
    lab python3 lab/matrix.py --server inetd
    ;;
runs)
    lab python3 lab/run.py --server inetd --target ssh
    lab python3 lab/run.py --server inetd --target ssh-forced
    lab python3 lab/run.py --server inetd --target shld
    lab python3 lab/run.py --server inetd --target shld --repeat 10
    lab python3 lab/screens.py --server inetd --target shld
    ;;
*)
    echo "usage: sh scripts/ci-linux.sh shard K/N | matrix | runs" >&2
    exit 2
    ;;
esac
