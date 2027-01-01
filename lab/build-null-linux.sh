#!/bin/sh
# Builds the null control of lab/tests/test_session_killed.py for Linux: target/linux-null/shld is `shld` as it was
# before the monitor ran anything for a killed tool (`None` where `main.rs` gives `Some(&on_death)`).
#
#   sh lab/build-null-linux.sh
#
# Same image and rules as build-linux.sh (the only step that uses the network is the fetch of the crates). The tests
# find the binary through SHLD_NULL_BIN=/work/target/linux-null/shld.
set -eu

IMAGE="rust:1.101.0@sha256:5acc77a1b13f4770295cabb9bec92ad15fea1f773af2e468a26af954b2fb31be"

cd "$(dirname "$0")/.."
mkdir -p target/linux-null

docker run --rm \
    -v "$PWD":/src:ro \
    -v "$PWD/target/linux-null":/out \
    -w /tmp \
    -e CARGO_TARGET_DIR=/out/build \
    -e CARGO_HOME=/out/cargo \
    -e HOST_UID="$(id -u)" \
    -e HOST_GID="$(id -g)" \
    "$IMAGE" \
    sh -c 'status=0; mkdir tree && cp -R /src/src /src/Cargo.toml /src/Cargo.lock tree/ && cd tree \
        && sed -i "s/Some(&on_death),/None,/" src/main.rs && ! grep -q "Some(&on_death)" src/main.rs \
        && cargo build --locked && cp /out/build/debug/shld /out/shld || status=$?; chown -R "$HOST_UID:$HOST_GID" /out; exit $status'

echo "build-null-linux.sh: OK target/linux-null/shld"
