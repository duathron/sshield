# Linux side of the test lab. Build for the host architecture:
#   docker build -t sshield-lab -f lab/Dockerfile lab
# Run the lab tests (root, no network, source mounted read-only; build the Linux binary of shld first with
# `sh lab/build-linux.sh`):
#   docker run --rm --network none -v "$PWD":/work:ro -w /work -e PYTHONDONTWRITEBYTECODE=1 \
#     -e SHLD_BIN=/work/target/linux/shld \
#     sshield-lab python3 -m pytest -p no:cacheprovider --timeout=30 lab/tests
# The digest is the multi-arch index of debian:trixie-slim, so the host architecture is picked at build time.
# gcc and libc6-dev compile the C witness of the pass-through test (lab/tests/stub_exec.c); rsync is one of the tools
# that start ssh themselves (lab/tests/test_d1_tools.py). tmux, vim and less are for the screen comparison
# (lab/screens.py). csh, tcsh, ksh and fish are login shells of the host in the tests of the start command
# (lab/tests/test_bootstrap_command.py); sh is dash, bash and zsh are here already. strace counts the programs that the
# bash of the tool starts (lab/tests/test_rc.py); setpriv (util-linux) runs a test as a user that is not root.
# sudo and two users with a password (labuser, labother) are for the tests of `shsu` (lab/tests/test_shsu.py); each test
# writes its own sudoers file (pwfeedback, NOPASSWD, none).
# The tag stays next to the digest so that Dependabot (docker ecosystem, /lab) can propose a newer index.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openssh-server openssh-client zsh git python3 procps python3-pytest python3-pytest-timeout \
        gcc libc6-dev rsync \
        tmux vim less \
        csh tcsh ksh fish \
        strace util-linux sudo \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd \
    && useradd -m -u 1500 -s /bin/bash labuser \
    && useradd -m -u 1501 -s /bin/bash labother \
    && echo 'labuser:lab-password-1' | chpasswd \
    && echo 'labother:lab-password-2' | chpasswd

ENV SHIELD_LAB_SERVER=inetd
