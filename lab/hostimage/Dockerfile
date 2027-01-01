# One image per host system of the host lab (lab/hostlab.py has the list of bases, pinned by digest):
#   docker build -t sshield-host-NAME --build-arg BASE=IMAGE@sha256:... --build-arg FAMILY=apt|dnf|yum|apk lab/hostimage
# The image is the image of the distribution plus what a server install has: openssh-server, sudo and, where the system
# has bash, bash-completion; then `less`, `top`, `strace` and `tmux` (for `--tmux`) for the tests, and the account `lab`
# (normal user, the start files of the distribution from /etc/skel, no password: `*`, so that `sshd` does not count it
# as locked). Keys and the
# configuration of `sshd` are made per run and copied in by lab/hostlab.py; nothing of them is in the image. Building an
# image is the only step of the host lab that uses the network (packages of the distribution; CentOS 7 from its vault).
ARG BASE
FROM ${BASE}
ARG FAMILY
COPY setup.sh /setup.sh
RUN sh /setup.sh "$FAMILY" && rm /setup.sh
