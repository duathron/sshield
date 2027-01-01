#!/bin/sh
# Builds the Linux binary of `shld` for the container lab: target/linux/shld (target/ is ignored by git).
#
#   sh lab/build-linux.sh            the debug build: target/linux/shld
#   sh lab/build-linux.sh release    the release build: target/linux/shld-release (for lab/throughput.py)
#
# The build runs in the official `rust` image, pinned by digest (the multi-arch index, so the architecture of the
# host is picked: arm64 on a Mac and on an arm runner, amd64 on an x86 runner). The image tag stays next to the digest
# so that a newer index can be proposed. The source is mounted read-only. This is the ONLY step of the lab that uses
# the network: cargo fetches the crates named in Cargo.lock. The lab run itself never does (`--network none`).
# The container runs as root, so at its end it gives everything it wrote under target/linux back to the user who
# started the script (also when the build failed): files of root there would break a later step on a Linux runner.
set -eu

case "${1:-debug}" in debug | release) ;; *) echo "usage: sh lab/build-linux.sh [debug|release]" >&2; exit 2 ;; esac

IMAGE="rust:1.101.0@sha256:5acc77a1b13f4770295cabb9bec92ad15fea1f773af2e468a26af954b2fb31be"

cd "$(dirname "$0")/.."
mkdir -p target/linux

docker run --rm \
    -v "$PWD":/src:ro \
    -v "$PWD/target/linux":/out \
    -w /src \
    -e CARGO_TARGET_DIR=/out/build \
    -e CARGO_HOME=/out/cargo \
    -e HOST_UID="$(id -u)" \
    -e HOST_GID="$(id -g)" \
    "$IMAGE" \
    sh -c 'status=0; if [ "$1" = release ]; then cargo build --release --locked && cp /out/build/release/shld /out/shld-release || status=$?; else cargo build --locked && cp /out/build/debug/shld /out/shld || status=$?; fi; chown -R "$HOST_UID:$HOST_GID" /out; exit $status' sh "${1:-debug}"

if [ "${1:-debug}" = release ]; then
    echo "build-linux.sh: OK target/linux/shld-release"
else
    echo "build-linux.sh: OK target/linux/shld"
fi
