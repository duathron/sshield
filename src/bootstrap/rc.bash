set +o posix
shopt -u inherit_errexit 2>/dev/null
unset ENV
exec 3<&-
# A second shell (`shsu`) is told so by a variable that is gone before anything else runs: the 32 hex digits of the B2 of its
# request, which every mark of that shell names; any other value counts as none.
__shld_2=0
__shld_sh=
if [[ ${__shld_sub-} =~ ^[0-9a-f]{32}$ ]]; then
    __shld_2=1
    __shld_sh=$__shld_sub
fi
unset __shld_sub
[ "$HISTFILE" = ~/.sh_history ] && HISTFILE=~/.bash_history
# --no-history: bash cuts the history file at once when a start file sets HISTFILESIZE while HISTFILE is set, so HISTFILE
# is gone before any start file runs (the file it named is read into memory later). --ir: the history of the host is kept
# whole: bash reads the history after the start file, and a value that is right from bash 4.2 on (a negative one means no
# limit only from 4.3) keeps it from being cut at the end; with `--no-history` the file is not ours to touch, so only the
# list in memory gets the room.
if [[ $__shld_nh == 1 ]]; then
    __shld_hf=${HISTFILE-}
    unset HISTFILE
fi
if [[ $__shld_ir == 1 ]]; then
    HISTSIZE=2000000000
    if [[ $__shld_nh != 1 ]]; then
        HISTFILESIZE=2000000000
        shopt -s histappend
    fi
fi
# The shell cannot keep a promise of the user. The first shell tells the tool, which ends the session; a second shell
# (`shsu`) says it in one line and ends with status 1, so that the user is back at the first prompt.
__shld_no() {
    if [[ $__shld_2 == 1 ]]; then
        builtin printf 'shld: --no-history cannot be kept in this shell: %s\n' "$2" >&2
    else
        builtin printf '\033]7711;%s;NO:%s\a' "$__shld_m" "$1"
    fi
    builtin exit 1
}
# `shsu` and `shsu -u NAME`: a shell as root, or as NAME, through `sudo`, with the prompt, the colours and the modes of this
# one. The tool is told first (REQ, with a new identifier of readiness: not a secret, B2) and last (END;B2, which closes the
# request when `sudo` is gone, whatever the reason). The text for the shell comes from the tool (src/bootstrap), the
# identifier is put into it here. `sudo -H` gives root its own HOME, so root writes no line into the history of this user.
# Without a start file of the host in the way: a function read here, before any of them runs, and the programs by
# their name through `builtin command`.
shsu() {
    builtin local __shld_u= __shld_b __shld_p __shld_k
    if (($# == 2)) && [[ $1 == -u && -n $2 && $2 != -* ]]; then
        __shld_u=$2
    elif (($# != 0)); then
        builtin printf 'usage: shsu [-u NAME]\n' >&2
        builtin return 2
    fi
    builtin printf -v __shld_b '%04x%04x%04x%04x%04x%04x%04x%04x' "$RANDOM" "$RANDOM" "$RANDOM" "$RANDOM" "$RANDOM" "$RANDOM" "$RANDOM" "$RANDOM"
    __shld_p=${__shld_part//$__shld_ph/$__shld_b}
    builtin printf '\033]7711;%s;REQ;%s\a' "$__shld_m" "$__shld_b"
    if [[ -n $__shld_u ]]; then
        "builtin" command sudo -H -u "$__shld_u" bash --norc -c "$__shld_p" shsu "${SSHIELD_SESSION-}" "${SSH_CONNECTION-}"
    else
        "builtin" command sudo -H bash --norc -c "$__shld_p" shsu "${SSHIELD_SESSION-}" "${SSH_CONNECTION-}"
    fi
    __shld_k=$?
    builtin printf '\033]7711;%s;END;%s\a' "$__shld_m" "$__shld_b"
    builtin return "$__shld_k"
}
# For C and T: the number of the last history entry, `;`, its text as `%q`. The number is the `\!` of the prompt before
# exactly when the text is the command that ran (a line that HISTCONTROL kept out leaves an older entry).
# The argument is `\#`, the number of the prompt, for T (bash before 4.4): at the first prompt of a shell no command came
# before, and the last entry of the history is one of an earlier session (a host that keeps its history file): none.
__shld_c() {
    builtin local __shld_a __shld_b
    if [[ ${1-} == 1 ]]; then
        builtin printf ';%q' ''
        builtin return 0
    fi
    __shld_a=$({ HISTTIMEFORMAT=; [[ -z ${HISTTIMEFORMAT-} ]] && builtin history 1; } 2>/dev/null)
    __shld_a=${__shld_a#"${__shld_a%%[0-9]*}"}
    __shld_b=${__shld_a%%[!0-9]*}
    __shld_a=${__shld_a#"$__shld_b"}
    builtin printf '%s;%q' "$__shld_b" "${__shld_a:2}"
}
# Prompt, colours and readline are a function that is read before any start file runs, so that no alias of the host
# reaches it. Each builtin is called with `builtin`, so that a function of the host with its name does not either (the
# text of `$(...)` is read again when it runs: there `"builtin"` is quoted against an alias). The options of the host
# come back at the end. Nothing here needs a value of IFS (every expansion that matters is quoted or an assignment), so
# the IFS of the host, read-only or not, is left as it is: an assignment to a read-only name would end this whole start.
__shld_main() {
    __shld_f=$-
    builtin set +eux
    # --no-history: the history file of the host (the default, or the one a start file named) is read into memory, so
    # that arrow up finds it, and HISTFILE goes again; PROMPT_COMMAND gets `"builtin" unset HISTFILE` as its last
    # entry, also when the host has none. The entry is quoted and uses `builtin`, so that an alias or a function
    # `unset` of the host does not reach it. If HISTFILE is set and read-only, or PROMPT_COMMAND cannot be assigned,
    # the promise cannot be kept: say so (the tool ends the session) and stop here.
    if [[ $__shld_nh == 1 ]]; then
        __shld_hf=${HISTFILE-$__shld_hf}
        builtin unset HISTFILE 2>/dev/null
        if [[ -n ${HISTFILE+set} ]]; then
            __shld_no histfile 'HISTFILE is read-only'
        fi
        # A PROMPT_COMMAND that cannot be assigned, set or not, has no place for the entry: refuse. It is tried in a
        # command substitution, the same way in every bash (`declare -p` shows nothing for a read-only variable that is
        # not set in bash 3.2; a failed assignment in a plain subshell stops the whole start there).
        if [[ $("builtin" eval 'PROMPT_COMMAND=x; "builtin" printf w' 2>/dev/null) != w ]]; then
            __shld_no promptcmd 'PROMPT_COMMAND is read-only'
        fi
        # The entry is there whether the host has a PROMPT_COMMAND or not, so that a file that is read later in the
        # session cannot bring HISTFILE back. An array runs entry by entry from bash 5.1 on; before that only the first
        # entry runs, and it is the text that `$PROMPT_COMMAND` gives. A new line (two, if the text ends in a backslash)
        # after the text of the host, which may end in `;` or a comment.
        __shld_x=$("builtin" declare -p PROMPT_COMMAND 2>/dev/null)
        __shld_x=${__shld_x#declare -}
        __shld_x=${__shld_x%% *}
        if [[ $__shld_x == *a* ]] && ((BASH_VERSINFO[0] > 5 || (BASH_VERSINFO[0] == 5 && BASH_VERSINFO[1] >= 1))); then
            PROMPT_COMMAND+=('"builtin" unset HISTFILE')
        else
            PROMPT_COMMAND=$PROMPT_COMMAND$'\n\n"builtin" unset HISTFILE'
        fi
        if [[ -n $__shld_hf && -r $__shld_hf ]]; then builtin history -r "$__shld_hf"; fi
    fi
    # Prompt: all in PS1, so that the PROMPT_COMMAND of the host stays as it is. The array has the empty value for
    # status 0 only, every other status gets the default (the number in red and a space). The directory is cleaned in a
    # subshell of bash (no program is run): `\w` passes control characters of the name on in every bash measured; the
    # subshell ends with the status it was given, so `$?` after it is the one of the command before.
    # A name that goes into the prompt (the directory, the user, the host) is cleaned in two steps, both in a subshell. First
    # `[:print:]` in the locale of the user: control characters and bytes that are no character become `?`. That class
    # lets through the Unicode characters that show nothing or reorder the line: the soft hyphen, the Arabic letter mark,
    # the Mongolian vowel separator, the zero-width, direction and separator characters (U+200B to U+200F, U+2028 to
    # U+202E), the word joiner and the isolates and shapes (U+2060 to U+206F), the byte order mark, the interlinear
    # annotations (U+FFF9 to U+FFFB) and the tag characters (U+E0000 to U+E007F). `__shld_bad` is the one list of exactly
    # these, the ones that reorder the line or have no width and that the README names; it is not the list of all format
    # characters (some others stay, none of them reorders the line). The list is patterns of the bytes of their UTF-8 form, so
    # the second step sets `LC_ALL=C` (in the subshell: the locale of the user stays) and each one becomes a single `?`.
    # The brackets are quoted, or the assignment would be a pathname expansion. No program is run.
    __shld_bad=(
        $'\xc2\xad'
        $'\xd8\x9c'
        $'\xe1\xa0\x8e'
        $'\xe2\x80''['$'\x8b'-$'\x8f'$'\xa8'-$'\xae'']'
        $'\xe2\x81''['$'\xa0'-$'\xaf'']'
        $'\xef\xbb\xbf'
        $'\xef\xbf''['$'\xb9'-$'\xbb'']'
        $'\xf3\xa0''['$'\x80'$'\x81'']''?'
    )
    # The cleaning, as text for `eval` (the user and the host name) and for the prompt: the two variables `__shld_v` and
    # `__shld_w` go through both steps. The second step needs `LC_ALL=C`; a host that made `LC_ALL` read-only does not
    # allow it (`declare -p` shows nothing for a read-only variable that is not set in bash 3.2, so it is tried, in a
    # command substitution like `PROMPT_COMMAND` below). Then every character that is not ASCII becomes `?` instead: the
    # umlauts are lost on such a host, nothing else.
    if [[ $("builtin" eval 'LC_ALL=C; "builtin" printf w' 2>/dev/null) == w ]]; then
        __shld_cl='__shld_v=${__shld_v//[![:print:]]/?};__shld_w=${__shld_w//[![:print:]]/?};LC_ALL=C;for __shld_k in "${__shld_bad[@]}";do __shld_v=${__shld_v//$__shld_k/?};__shld_w=${__shld_w//$__shld_k/?};done'
    else
        __shld_cl='__shld_v=${__shld_v//[![:print:]]/?};__shld_w=${__shld_w//[![:print:]]/?};__shld_v=${__shld_v//[![:ascii:]]/?};__shld_w=${__shld_w//[![:ascii:]]/?}'
    fi
    __shld_x=$(
        __shld_v=${USER:-${LOGNAME:-?}}
        __shld_w=${HOSTNAME:-?}
        __shld_w=${__shld_w%%.*}
        "builtin" eval "$__shld_cl"
        "builtin" printf '%s\n%s' "$__shld_v" "$__shld_w"
    )
    __shld_u=${__shld_x%%$'\n'*}
    __shld_h=${__shld_x#*$'\n'}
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
    __shld_d='$(__shld_s=$?;__shld_v=${PWD-};__shld_w=${HOME-};'$__shld_cl';[[ -n $__shld_w && ( $__shld_v == "$__shld_w" || $__shld_v == "$__shld_w"/* ) ]]&&__shld_v="~${__shld_v#"$__shld_w"}";"builtin" printf %s "$__shld_v";"builtin" exit "$__shld_s")'
    # The subscript of `__shld_sp` is quoted: in bash 3.2 it is split by the IFS of the host, and an IFS of digits would
    # make the status an empty subscript (no red status). A read-only PS1 keeps the prompt of the host: an assignment to it
    # would stop this whole file, so it is looked up.
    # Marks for the timeline (OSC 133), in `\[ \]`. `__shld_r`: why there are none (PS1, or from bash 4.4 PS0, read-only).
    # `__shld_nr` is the number of the last prompt, for C: in PS0 `\#` is one too high in bash 4.4. Before 4.4 there is
    # no PS0, so T in PS1 gives the text of the command that just ended.
    __shld_r=
    __shld_v=0
    if ((BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 4))); then __shld_v=1; fi
    __shld_t=$("builtin" declare -p PS1 2>/dev/null)
    __shld_t=${__shld_t#declare -}
    if [[ ${__shld_t%% *} == *r* ]]; then
        __shld_r=ps1
    elif [[ $__shld_v == 1 && $("builtin" eval 'PS0=x; "builtin" printf w' 2>/dev/null) != w ]]; then
        __shld_r=ps0
    fi
    __shld_kd= __shld_ka= __shld_kb= __shld_kt=
    if [[ -z $__shld_r ]]; then
        __shld_ko='\[\033]133;'
        __shld_kz='\a\]'
        __shld_kn=';'$__shld_m';'$__shld_sh';'
        __shld_kd=$__shld_ko'D'$__shld_kn'$((__shld_nr=\#));$?;$(__shld_s=$?;"builtin" printf %q "${PWD-}";"builtin" exit "$__shld_s")'$__shld_kz
        __shld_ka=$__shld_ko'A'$__shld_kn'\#;\!'$__shld_kz
        __shld_kb=$__shld_ko'B'$__shld_kn'\#'$__shld_kz
        if [[ $__shld_v == 0 ]]; then
            __shld_kt=$__shld_ko'T'$__shld_kn'\#;$(__shld_s=$?;__shld_c \#;"builtin" exit "$__shld_s")'$__shld_kz
        else
            PS0='\033]133;C'$__shld_kn'${__shld_nr};$(__shld_c)\a'${PS0-}
            builtin export -n PS0
        fi
        # A continuation line: P, the PS2 of the host, B.
        if [[ $("builtin" eval 'PS2=x; "builtin" printf w' 2>/dev/null) == w ]]; then
            PS2=$__shld_ko'P'$__shld_kn'\#'$__shld_kz${PS2-'> '}$__shld_kb
            builtin export -n PS2
        fi
    fi
    if [[ $__shld_r != ps1 ]]; then
        PS1=$__shld_kt$__shld_kd$__shld_ka$__shld_wf$__shld_top$__shld_wo' '$__shld_wu'${__shld_u}'$__shld_wo$__shld_wf@$__shld_wo$__shld_wh'${__shld_h}'$__shld_wo'  '$__shld_wp$__shld_d$__shld_wo'\n'$__shld_wf$__shld_bottom$__shld_wo'${__shld_sp["$?"]-'$__shld_wa'$?'$__shld_wo' }'$__shld_wr$__shld_arrow$__shld_wo' '$__shld_kb
        # A host that exports PS1 would hand our text to every shell below this one, where `__shld_u` is not set.
        builtin export -n PS1
    fi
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
    if [[ -r $__shld_t ]]; then builtin read -r -d '' __shld_o < "$__shld_t"; fi
    for __shld_d in colored-stats colored-completion-prefix show-all-if-ambiguous mark-symlinked-directories; do
        # Readline takes blanks before `set` and between `set` and the name.
        __shld_x=$'\n[[:blank:]]*set[[:blank:]]+'$__shld_d
        [[ $'\n'$__shld_o =~ $__shld_x ]] || builtin bind "set $__shld_d on" 2>/dev/null
    done
    __shld_t=$("builtin" bind -q previous-history 2>/dev/null)
    __shld_o=$("builtin" bind -q next-history 2>/dev/null)
    for __shld_d in '\e[A' '\eOA'; do
        [[ $__shld_t == *'"'"$__shld_d"'"'* ]] && builtin bind "\"$__shld_d\": history-search-backward" 2>/dev/null
    done
    for __shld_d in '\e[B' '\eOB'; do
        [[ $__shld_o == *'"'"$__shld_d"'"'* ]] && builtin bind "\"$__shld_d\": history-search-forward" 2>/dev/null
    done
    builtin unset __shld_v __shld_ko __shld_kz __shld_kn __shld_kd __shld_ka __shld_kb __shld_kt
    builtin unset __shld_x __shld_c_user __shld_c_host __shld_c_path __shld_c_frame __shld_c_alarm __shld_c_off __shld_s_top __shld_s_top_ascii __shld_s_bottom __shld_s_bottom_ascii __shld_s_arrow __shld_s_arrow_ascii __shld_wf __shld_wu __shld_wh __shld_wp __shld_wa __shld_wo __shld_wr __shld_top __shld_bottom __shld_arrow __shld_t __shld_d __shld_o __shld_cl
    case $__shld_f in *e*) builtin set -e ;; esac
    case $__shld_f in *u*) builtin set -u ;; esac
    case $__shld_f in *x*) builtin set -x ;; esac
    builtin unset __shld_f
    if [[ $__shld_nh == 1 ]]; then
        builtin printf 'shld: shell history is NOT written on this host (--no-history); logins and audit logs still are\n'
    fi
    # A second shell says nothing more to the tool: its first shell is up already.
    if [[ $__shld_2 == 0 ]]; then
        builtin printf '\033]7711;%s;UP\a' "$__shld_m"
        # Only address characters reach the terminal.
        __shld_x=${SSH_CONNECTION-}
        if [[ -n ${__shld_x//[0-9A-Za-z:.% _-]/} ]]; then __shld_x=; fi
        builtin printf '\033]7711;%s;CONN;%s\a' "$__shld_m" "$__shld_x"
        if [[ -n $__shld_r ]]; then builtin printf '\033]7711;%s;NOMARKS;%s\a' "$__shld_m" "$__shld_r"; fi
    fi
    # --tmux comes after UP, as the first command of the session. The shell is back at its prompt when tmux is left. A
    # second shell does not start it.
    if [[ -n $__shld_tmux && $__shld_2 == 0 ]]; then
        if [[ -n ${TMUX-} ]]; then
            builtin printf 'shld: already inside tmux: %s is not started\n' "$__shld_tmux"
        elif ! "builtin" type -P tmux >/dev/null 2>&1; then
            builtin printf 'shld: tmux is missing on this host: session without it\n'
        else
            # The name is compared with the whole lines of the list: `has-session -t =NAME` is unknown to tmux 1.8, and
            # `-t NAME` alone takes a session that only begins with it.
            __shld_t=$("builtin" command tmux list-sessions -F '#{session_name}' 2>/dev/null)
            if [[ $'\n'$__shld_t$'\n' == *$'\n'"$__shld_tmux"$'\n'* ]]; then __shld_x=existing; else __shld_x=new; fi
            builtin printf 'shld: tmux session %s (%s): keeps running on this host until you end it\n' "$__shld_tmux" "$__shld_x"
            "builtin" command tmux new-session -A -s "$__shld_tmux" || builtin printf 'shld: tmux ended with status %s\n' "$?"
        fi
    fi
    builtin unset __shld_hf __shld_x __shld_t __shld_2 __shld_r __shld_sh
    builtin unset -f __shld_main __shld_no
}
# Said when the login shell is another one.
if [[ -n ${SHELL-} && ${SHELL##*/} != bash && $__shld_2 == 0 ]]; then
    __shld_t=${SHELL##*/}
    case $__shld_t in '' | *[!A-Za-z0-9._+-]*) __shld_t='another shell' ;; esac
    printf 'shld: using bash instead of %s\n' "$__shld_t"
    unset __shld_t
fi
# What sshd shows a login shell, then the start files of a login shell. One command, so that no alias that a start file
# makes can change how the rest of it is read.
if [[ $__shld_ir == 0 ]]; then
    if [[ ! -e ~/.hushlogin && $__shld_2 == 0 ]]; then
        for __shld_t in /run/motd.dynamic /etc/motd; do
            if [[ -f $__shld_t && -r $__shld_t ]]; then
                IFS= read -r -d '' __shld_d < "$__shld_t"
                printf %s "$__shld_d"
            fi
        done
        unset __shld_t __shld_d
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
__shld_main
