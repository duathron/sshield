# Linux side of the test lab. Build for the host architecture:
#   docker build -t sshield-lab -f lab/Dockerfile lab
# Run the lab tests (root, no network, source mounted read-only):
#   docker run --rm --network none -v "$PWD":/work:ro -w /work -e PYTHONDONTWRITEBYTECODE=1 \
#     sshield-lab python3 -m pytest -p no:cacheprovider --timeout=30 lab/tests
# The digest is the multi-arch index of debian:trixie-slim, so the host architecture is picked at build time.
FROM debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openssh-server openssh-client zsh git python3 procps python3-pytest python3-pytest-timeout \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd

ENV SHIELD_LAB_SERVER=inetd
