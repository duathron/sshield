#!/bin/sh
# Installs what a server has on top of the image of the distribution (see Dockerfile). Argument: the package family.
set -eu
family=${1:?family}
case "$family" in
apt)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends openssh-server sudo bash-completion less procps strace tmux
    rm -rf /var/lib/apt/lists/*
    mkdir -p /run/sshd
    useradd -m -s /bin/bash lab
    ;;
dnf)
    dnf -y install openssh-server sudo bash-completion less procps-ng strace tmux
    dnf clean all
    useradd -m -s /bin/bash lab
    ;;
yum)
    # CentOS 7 is out of support: its repositories live in the vault, which keeps the last release, 7.9.2009, in the
    # layout of the mirrors (the base URL of the image names `centos` on x86_64 and `altarch` on arm64).
    sed -i -e 's|^mirrorlist=|#mirrorlist=|' -e 's|^#baseurl=http://mirror.centos.org/|baseurl=http://vault.centos.org/|' -e '/^baseurl=/s|\$releasever|7.9.2009|' /etc/yum.repos.d/CentOS-*.repo
    yum -y install openssh-server sudo bash-completion less procps-ng strace tmux
    yum clean all
    useradd -m -s /bin/bash lab
    ;;
apk)
    # No bash and no bash-completion: this is the host without bash.
    apk add --no-cache openssh-server sudo less strace
    mkdir -p /var/empty
    adduser -D -s /bin/ash lab
    ;;
*)
    echo "setup.sh: unknown family $family" >&2
    exit 2
    ;;
esac
# `sshd` without PAM treats a password field that starts with `!` as a locked account; `*` is a password nobody knows.
sed -i -e 's/^lab:![^:]*:/lab:*:/' -e 's/^root:![^:]*:/root:*:/' /etc/shadow
