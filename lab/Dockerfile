# Linux side of the test lab. Build for the host architecture:
#   docker build -t sshield-lab -f lab/Dockerfile lab
# Run the lab tests (root, no network, source mounted read-only):
#   docker run --rm --network none -v "$PWD":/work:ro -w /work -e PYTHONDONTWRITEBYTECODE=1 \
#     sshield-lab python3 -m pytest -p no:cacheprovider --timeout=30 lab/tests
# The digest is the multi-arch index of debian:trixie-slim, so the host architecture is picked at build time.
# The tag stays next to the digest so that Dependabot (docker ecosystem, /lab) can propose a newer index.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openssh-server openssh-client zsh git python3 procps python3-pytest python3-pytest-timeout \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd

ENV SHIELD_LAB_SERVER=inetd
