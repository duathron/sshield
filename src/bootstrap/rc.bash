set +o posix
shopt -u inherit_errexit 2>/dev/null
unset ENV
exec 3<&-
[ "$HISTFILE" = ~/.sh_history ] && HISTFILE=~/.bash_history
if [[ -n ${SHELL-} && ${SHELL##*/} != bash ]]; then
    __shld_t=${SHELL##*/}
    case $__shld_t in '' | *[!A-Za-z0-9._+-]*) __shld_t='another shell' ;; esac
    printf 'shld: using bash instead of %s\n' "$__shld_t"
fi
# What sshd shows a login shell, then the start files of a login shell. All in one command, so that no alias of the
# host changes what the rest of it parses.
if [[ $__shld_ir == 0 ]]; then
    if [[ ! -e ~/.hushlogin ]]; then
        for __shld_t in /run/motd.dynamic /etc/motd; do
            if [[ -f $__shld_t && -r $__shld_t ]]; then
                IFS= read -r -d '' __shld_d < "$__shld_t"
                printf %s "$__shld_d"
            fi
        done
    fi
    if [[ -r /etc/profile ]]; then builtin . /etc/profile; fi
    if [[ -r ~/.bash_profile ]]; then
        builtin . ~/.bash_profile
    elif [[ -r ~/.bash_login ]]; then
        builtin . ~/.bash_login
    elif [[ -r ~/.profile ]]; then
        builtin . ~/.profile
    fi
fi
builtin unset __shld_t __shld_d
# The rest is a function, parsed before any start file ran, so that no alias of the host reaches it; `builtin` keeps a
# function of the host with the name of a builtin away. The options of the host come back at its end.
__shld_main() {
    local IFS=$' \t\n' __shld_f=$- __shld_d __shld_t __shld_o __shld_wf __shld_wu __shld_wh __shld_wp __shld_wa __shld_wo __shld_wr __shld_top __shld_bottom __shld_arrow
    builtin set +eux
    # Prompt: all in PS1, so that the PROMPT_COMMAND of the host stays as it is. The array has the empty value for
    # status 0 only, every other status gets the default (the number in red and a space). The directory is cleaned in a
    # subshell of bash (no program is run): `\w` passes control characters of the name on in every bash measured; the
    # subshell ends with the status it was given, so `$?` after it is the one of the command before.
    __shld_u=${USER:-${LOGNAME:-?}}
    __shld_u=${__shld_u//[![:print:]]/?}
    __shld_h=${HOSTNAME:-?}
    __shld_h=${__shld_h%%.*}
    __shld_h=${__shld_h//[![:print:]]/?}
    __shld_sp=("")
    __shld_wf=${__shld_c_frame:+\\[$__shld_c_frame\\]}
    __shld_wu=${__shld_c_user:+\\[$__shld_c_user\\]}
    __shld_wh=${__shld_c_host:+\\[$__shld_c_host\\]}
    __shld_wp=${__shld_c_path:+\\[$__shld_c_path\\]}
    __shld_wa=${__shld_c_alarm:+\\[$__shld_c_alarm\\]}
    __shld_wo=${__shld_c_off:+\\[$__shld_c_off\\]}
    __shld_wr=$__shld_wf
    if [[ ${EUID-} == 0 ]]; then
        __shld_wu=$__shld_wa
        __shld_wr=$__shld_wa
    fi
    __shld_top=$__shld_s_top_ascii
    __shld_bottom=$__shld_s_bottom_ascii
    __shld_arrow=$__shld_s_arrow_ascii
    if ((${#__shld_s_arrow} == 1)); then
        __shld_top=$__shld_s_top
        __shld_bottom=$__shld_s_bottom
        __shld_arrow=$__shld_s_arrow
    fi
    __shld_d='$(s=$?;p=${PWD-};p=${p//[![:print:]]/?};h=${HOME-};h=${h//[![:print:]]/?};[[ -n $h && ( $p == "$h" || $p == "$h"/* ) ]]&&p="~${p#"$h"}";builtin printf %s "$p";exit $s)'
    {
        PS1=$__shld_wf$__shld_top$__shld_wo' '$__shld_wu'${__shld_u}'$__shld_wo$__shld_wf@$__shld_wo$__shld_wh'${__shld_h}'$__shld_wo'  '$__shld_wp$__shld_d$__shld_wo'\n'$__shld_wf$__shld_bottom$__shld_wo'${__shld_sp[$?]-'$__shld_wa'$?'$__shld_wo' }'$__shld_wr$__shld_arrow$__shld_wo' '
    } 2>/dev/null
    # ls and grep in colour, unless the host has its own; chosen by the system, never by a trial call.
    if [[ -n $__shld_c_user ]]; then
        case $OSTYPE in
            linux* | cygwin* | msys*) __shld_t=--color=auto ;;
            darwin* | freebsd* | dragonfly*) __shld_t=-G ;;
            *) __shld_t= ;;
        esac
        if [[ -n $__shld_t ]]; then
            builtin alias ls >/dev/null 2>&1 || builtin declare -F ls >/dev/null 2>&1 || builtin alias ls="ls $__shld_t"
            builtin alias grep >/dev/null 2>&1 || builtin declare -F grep >/dev/null 2>&1 || builtin alias grep='grep --color=auto'
        fi
    fi
    # Readline: a setting that ~/.inputrc or $INPUTRC names stays the user's; a key of the host that is not the default
    # stays as it is. An old bash does not know some of the variables and says nothing.
    __shld_t=${INPUTRC:-~/.inputrc}
    [[ -r $__shld_t ]] || __shld_t=/etc/inputrc
    __shld_o=
    if [[ -r $__shld_t ]]; then IFS= read -r -d '' __shld_o < "$__shld_t"; fi
    for __shld_d in colored-stats colored-completion-prefix show-all-if-ambiguous mark-symlinked-directories; do
        [[ $__shld_o == *"$__shld_d"* ]] || builtin bind "set $__shld_d on" 2>/dev/null
    done
    __shld_t=$(builtin bind -q previous-history 2>/dev/null)
    __shld_o=$(builtin bind -q next-history 2>/dev/null)
    for __shld_d in '\e[A' '\eOA'; do
        [[ $__shld_t == *'"'$__shld_d'"'* ]] && builtin bind "\"$__shld_d\": history-search-backward" 2>/dev/null
    done
    for __shld_d in '\e[B' '\eOB'; do
        [[ $__shld_o == *'"'$__shld_d'"'* ]] && builtin bind "\"$__shld_d\": history-search-forward" 2>/dev/null
    done
    builtin unset __shld_c_user __shld_c_host __shld_c_path __shld_c_frame __shld_c_alarm __shld_c_off __shld_s_top __shld_s_top_ascii __shld_s_bottom __shld_s_bottom_ascii __shld_s_arrow __shld_s_arrow_ascii
    case $__shld_f in *e*) builtin set -e ;; esac
    case $__shld_f in *u*) builtin set -u ;; esac
    case $__shld_f in *x*) builtin set -x ;; esac
    builtin printf '\033]7711;%s;UP\a' "$__shld_m"
    builtin unset -f __shld_main
    return 0
}
__shld_main
