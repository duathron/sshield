set +o posix
shopt -u inherit_errexit 2>/dev/null
unset ENV
exec 3<&-
[ "$HISTFILE" = ~/.sh_history ] && HISTFILE=~/.bash_history
PS1='P> '
printf '\033]7711;%s;UP\a' "$__shld_m"
