#!/bin/sh
# A stand-in for `sudo` for the tests of `shsu` on a machine without the lab container (macOS): it never gives any right,
# it only asks for a password like `sudo` does (on the terminal, without echo, three tries) and then runs the command as
# the same user. The real `sudo` of the machine is never called by the tests.
#
#   FAKE_SUDO_MODE   password:<text>   ask, and accept <text> only
#                    nopasswd          run at once
#                    deny              say that the user may not
#   FAKE_SUDO_LOG    a file: one line for each call, every word of the call after a `|`
#
# Words it knows: `-H`, `-u NAME`; the rest is the command.
# One line for each call, the words separated by `|`, so that a name with a blank is seen as one word.
if [ -n "$FAKE_SUDO_LOG" ]; then
    for word in "$@"; do printf '|%s' "$word"; done >>"$FAKE_SUDO_LOG"
    printf '|\n' >>"$FAKE_SUDO_LOG"
fi
while [ $# -gt 0 ]; do
    case $1 in
        -H) shift ;;
        -u) shift 2 ;;
        *) break ;;
    esac
done
case $FAKE_SUDO_MODE in
    nopasswd) exec "$@" ;;
    deny)
        printf '%s is not in the sudoers file.\n' "$(id -un)" >&2
        exit 1
        ;;
    password:*)
        want=${FAKE_SUDO_MODE#password:}
        tries=0
        while [ "$tries" -lt 3 ]; do
            saved=$(stty -g </dev/tty)
            stty -echo </dev/tty
            printf '[sudo] password for %s: ' "$(id -un)" >/dev/tty
            IFS= read -r got </dev/tty || got=
            stty "$saved" </dev/tty
            printf '\n' >/dev/tty
            if [ "$got" = "$want" ]; then exec "$@"; fi
            tries=$((tries + 1))
            [ "$tries" -lt 3 ] && printf 'Sorry, try again.\n' >/dev/tty
        done
        printf 'sudo: 3 incorrect password attempts\n' >&2
        exit 1
        ;;
esac
printf 'fake sudo: no mode\n' >&2
exit 1
