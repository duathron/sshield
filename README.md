# SSHield

**Work in progress.** `shld` starts a normal interactive SSH session through the real OpenSSH client and behaves like
plain `ssh` while you work in it. The comfort, the record, the receipt and file transfer are planned and not built.
Names, options and behaviour may still change.

SSHield (binary `shld`) is meant to become a wrapper around the real OpenSSH client with comfort around the session. Its
tagline: a guarded SSH session, with your shell comfort, a verifiable record of what you did, and no files of ours on the
host. It is meant mainly for defensive work on customer systems. Authorised offensive engagements use the same features
and get none of their own.

## What works today

- `shld [ssh options] [user@]host` starts an interactive session with the real `ssh`. OpenSSH does the authentication:
  what `ssh` asks for at the login (passphrase, password) never passes through `shld`. What you type in the session
  does pass through its memory, a key or a `sudo` password too; none of it is stored.
- The lab in `lab/` compares Ctrl-C, Ctrl-Z, `fg`, a job in the background, window resize and the terminal modes after the
  session with plain `ssh`, on macOS and in a Linux container.
- `shld --version` prints the version.
- `--plain` in front of the host runs `ssh` as it is, with your arguments. A command line that is not an interactive
  session is also handed to `ssh` unchanged: a remote command, options such as `-N`, `-T` or `-W`, no terminal on stdin,
  stdout or stderr, or a configuration with `RemoteCommand` or `RequestTTY no`.

- On a host with bash and `base64`, the session ends at a bash that `shld` starts, with a start file that the tool sends
  over the same channel; nothing is written on the host. The bash reads the start files of a login shell as `sshd`
  would (`/etc/profile`, then the first of `~/.bash_profile`, `~/.bash_login`, `~/.profile`) and shows the message of
  the day first, unless `~/.hushlogin` exists. The prompt has two lines, `╭─ user@host  ~/path` and `╰─❯`, in colour
  (root: user name and `❯` in red); after a command that failed, its status stands in red before the `❯`. Where bash
  does not count UTF-8, the signs are ASCII. `NO_COLOR` switches the colours off. The path is cleaned: a control
  character in a directory name shows as `?` and no name runs anything. `ls` and `grep` get colour and the readline
  settings for coloured completion, `show-all-if-ambiguous` and search with the arrow keys from the start of the line
  are set, unless your own start files, `~/.inputrc` or an alias of yours say otherwise. If your start files make
  `PS1` read-only or set it in `PROMPT_COMMAND`, your prompt stays. When the login shell is another one (zsh, fish),
  one line says `shld: using bash instead of NAME`. Keys typed while the host starts are held (at most 5 s, 64 KB) and
  arrive in order afterwards; Ctrl-C is not held. Where that does not work, you get a normal
  session and one line that says why (`shld: bash cannot be started on this host: plain session without prompt and
  colours`). A host that does not answer within 5 s keeps its normal session. With `--ir` or `--no-history` there is no
  fallback: if the host cannot keep the promise, `shld` ends with status 2 and says so.
- `--ir`, `--no-history` and `--tmux NAME` need an interactive session; a command line that passes through to plain
  `ssh` ends with status 2 and `shld: NAMES needs an interactive session on a terminal, and this command line runs
  plain ssh` (`need` when more than one name is given).
- `--ir` (incident response: change as little as possible on the host). The bash starts in a clean environment
  (`env -i`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `TERM`, `LANG` and `SSH_CONNECTION` of the login, the `PATH`
  `/usr/sbin:/usr/bin:/sbin:/bin`), reads no start file (`/etc/profile`, `/etc/bash.bashrc`, `~/.bashrc`, `~/.profile`,
  `~/.bash_profile`, `BASH_ENV`, `ENV`) and shows no message of the day. The history of the host is kept whole: bash
  would cut `~/.bash_history` to 500 lines at the end of the session, so the room for the history is set to 2 000 000 000
  lines (a negative value means no limit only from bash 4.3; this one is right from 4.2) and it is appended, not
  rewritten, so that two logins at once keep each other's lines. Measured on bash 4.2, 5.1 and 5.2, with a history that
  has time stamps, when the session ends by `exit`, by `~.` and by `SIGKILL` of the tool: the old file is a byte-exact
  prefix of the new one, and the new lines follow. It needs bash 4 or newer on the host (bash 3 is refused with status
  2). Limit: `sshd` first starts the login shell of the account with the start command. When that shell is a bash that
  Debian built, it reads `~/.bashrc` (not `BASH_ENV`) when `sshd` runs it, before `shld` can do anything. That is the host
  and the same without `shld`; a login shell such as `sh` or `dash` does not.
- `--no-history`: the shell history of the host stays untouched, the same bytes and the same modification time, from
  the login to the end of the session (`exit`, `~.`, `SIGKILL` of the tool). The history file (`~/.bash_history`, the
  one that `HISTFILE` names in the environment, or the one a start file names) is read into memory, so that arrow up
  still finds its lines, and `HISTFILE` is removed before the start files run (bash cuts the file at once when a start
  file sets `HISTFILESIZE` while `HISTFILE` is set) and again as the last entry of `PROMPT_COMMAND`. At the start one line
  says `shld: shell history is NOT written on this host (--no-history); logins and audit logs still are`. If `HISTFILE`
  or a `PROMPT_COMMAND` that is set is read-only, the promise cannot be kept: `shld` ends with status 2 (`HISTFILE is
  read-only`, `PROMPT_COMMAND is read-only`). Limits: a start file or a prompt command of the host that writes history
  by itself, to a file of its own (`HISTFILE=~/h; history -a`, `history -a ~/file`), is not stopped; a start file that
  sets `HISTFILE` itself and then `HISTFILESIZE` cuts that file, as it does without the tool; a start file that ends
  the shell, or runs another program with `exec`, gives no prompt, so after 30 s at the latest (or when the channel
  ends) `shld` ends with status 2. Logins and audit logs of the host (`sshd`, `auth.log`, `auditd`) are not touched.
  It cannot be combined with `--tmux` (status 2): the shells inside `tmux` are not started by `shld` and write their
  history.
- `--tmux NAME` (letters, digits, `-` and `_`): once the prompt is set up, `tmux new-session -A -s NAME` is the first
  command. One line before it says `shld: tmux session NAME (new): keeps running on this host until you end it` (or
  `(existing)`). An existing session is attached as it is: same windows, same options. When you detach or end it, you
  are at the prompt of `shld`; the session stays on the host, also when the connection is lost. Without `tmux` on the
  host, one line says `shld: tmux is missing on this host: session without it`; inside `tmux` already (`$TMUX` is set)
  `shld: already inside tmux: NAME is not started`. When the host falls back to a plain session, its line ends with
  `; tmux was not started`. It cannot be combined with `--ir` or `--no-history` (status 2).

- `shsu` (a function in the shell that `shld` starts): a root shell through `sudo`, with the same prompt, colours and
  modes. `shsu -u NAME` gives the shell of another user (NAME is not empty and does not start with `-`; it goes to `sudo`
  as one word). Other arguments print `usage: shsu [-u NAME]` and give status 2. `shsu` runs `sudo -H bash -c '...'` with
  `sudo` of the host and returns the status of the second shell; `exit` or Ctrl-D leads back to the old prompt. Ctrl-C,
  Ctrl-Z and `&` work as with `sudo -i`. OpenSSH and `sudo` do the authentication: the password is typed at the prompt of
  `sudo`, goes through `shld` like any other key and is not stored. `shsu` inside a `shsu` shell works (root to another
  user).
  How the start works: `shsu` makes a new random identifier, tells the tool (`REQ`), and `sudo` starts a bash that waits
  for the start file. While `sudo` asks for the password, the keyboard goes to the host unchanged. When the bash is
  ready, it sends a signal (`RDY`) with the identifier; the tool holds the keyboard (64 KB, 5 s), sends a random word
  of 32 hex digits and no line break, and the bash answers with it. Only then the tool sends the start file. The word
  comes first because a start file of about 17 KB sent to a `sudo` prompt costs password attempts and can reach the
  prompt (measured with `sudo` 1.9.16 and `pwfeedback`); the word alone cost none. A program that fakes `RDY` while you
  type the password gets nothing: if no right answer comes within 5 s (or the answer has the wrong length), the tool
  drops what it held, sends Ctrl-U (a half typed password is cleared), says `shld: unexpected ready signal, nothing was
  sent to it: press Ctrl-C and start shsu again` and closes the request. The request stays closed: a second `RDY` of it
  counts for nothing. The real bash then gives up after about 6 s and `shsu` ends with status 1. When `sudo` ends while
  the keyboard is held (after a fake `RDY`, by its own time limit for the password), what was held is dropped too and
  Ctrl-U is sent: a password with its Enter never reaches the prompt or the history. A request counts for 120 s, a
  signal counts once, and a request needs a session that is up.
  In the second shell, `--ir` gives a clean environment (`HOME`, `USER`, `LOGNAME`, `SHELL` of the target user, no start
  files, the history kept whole; bash 3 is refused), `--no-history` leaves the history file of that user untouched. If the
  promise cannot be kept (`HISTFILE` or `PROMPT_COMMAND` read-only), one line says so and the second shell ends with
  status 1: you are back at the first prompt, the session goes on. Without `--ir` the start files of a login shell
  run as with `sudo -i`. `--tmux` does nothing in the second shell and there is no message of the day.
  What the host logs: `sudo` writes the whole command line into its log and into `auth.log` or the journal. That line
  holds the start part of the second shell (about 0.7 KB, no secret; the start file itself is not in it) and the random
  identifier. The host sees that `shsu` was used, as it sees `sudo -i`. Limits: needs `sudo` that may run `bash` as the
  target user and `bash` and `base64` on the host. A host with `Defaults requiretty` is not tested.
  Nothing is held while you type the password: the tool holds keys only from the signal to the answer of the bash.

## What is still missing

When the host leaves mouse, focus, paste or keyboard modes, or the second screen, switched on, `shld` does not switch
them off yet, the same as plain `ssh`.

Record, receipt and file transfer are planned. The options and subcommands that belong to them (`--case`,
`--no-record`, `--facts`, `--no-facts`, `--no-filter`, `get`, `put`, `facts`,
`diff`, `note`, `out`, `ls`, `play`, `report`, `verify`) end with `shld: NAME is not available yet` and status 2, before
anything is started.

## Build and run

Needs Rust 1.101.0 (`rust-toolchain.toml`) and an OpenSSH client (`ssh`) in `PATH`.

    cargo build --locked
    target/debug/shld --version
    target/debug/shld user@host

## Differences to plain `ssh`

All of these are measured in the lab (`lab/`) or follow from the code.

- `shld` logs in with `ssh` once and then runs the session over a shared connection of its own (a control socket in a
  directory under `/tmp`). Because of that the escapes `~C` and `~&` answer with the refusal of OpenSSH for shared
  connections (`~C escape not available to multiplexed sessions`, `~& escape not available to multiplexed sessions`).
- The last line of a session reads `Shared connection to HOST closed.` instead of `Connection to HOST closed.`.
- A signal sent to the tool during a session (SIGHUP, SIGINT, SIGQUIT or SIGTERM) goes on to its `ssh`, and the tool ends
  by the same signal (status 129, 130, 131 and 143), where plain `ssh` ends with 255. At the login it is different for
  SIGINT and SIGQUIT: Ctrl-C at the password or passphrase prompt ends with 255, as with `ssh`; SIGHUP and SIGTERM end the
  tool by the signal at the login too.
- `shld` sets the core limit to 0 (the soft limit; the hard limit stays) when a session starts, so no core file holds
  text of the session. The `ssh` of the login, of the shared connection and of the session, and the programs that they
  start (`ProxyCommand`, `LocalCommand`), inherit it. Where core dumps go to a program (`core_pattern` with a pipe),
  that program decides: the kernel does not apply the limit there. Pass-through to plain `ssh` keeps the limit of the
  caller.
- After a hard kill of `shld` (`kill -9`) of the main process during a session, the process that holds the session ends
  the shared connection (`ssh -O exit`) and the login on the host with it, with its port and agent forwardings: gone
  from the host after 0.3 to 0.8 s in the lab (also with a full-screen program, a stopped session, a remote process that
  ignores SIGHUP, and a hanging network), as after `kill -9` of plain `ssh`. The session `ssh` and that process also end
  when the caller blocks SIGHUP. The call has no terminal and ends after 5 s at the latest. The shared connection stays
  for up to 60 s (`ControlPersist=60`) only when the process that holds the session is killed too (`kill -9` of the whole
  process group, or of both), when `shld` is killed during the login (before the session starts) or in the moment
  between two sessions (the handshake falls back to a plain session), and where the call cannot be made. The directory
  under `/tmp` stays until the next start of `shld`, which removes it once it is older than 10 minutes.
- `kill -INT` or `kill -QUIT` sent to `shld` alone, during the login, is not passed on to the login `ssh`; SIGTERM and
  SIGHUP are. Ctrl-C at the keyboard works as with plain `ssh`.
- `LocalCommand` runs once, at the login, not again for the session.
- A `Match exec` in your `ssh_config` runs more than once per start: `shld` asks `ssh` for the configuration, logs in, and
  starts the session, and each of these reads the configuration.
- `ssh` is taken from the absolute directories in `PATH` only; relative and empty entries are skipped, and so is a program
  that is `shld` itself.
- Large input is slower than with `ssh` on macOS (10 MB: 15.7 s against 4.2 s in the lab). Nothing is lost.
- After the start file has been sent, `ssh` is not at the start of a line: `~.` as the very first keys works only after
  Enter.
- The bash of the session is a login shell for its start files, but `shopt login_shell` says `off`: `logout` does not
  work (use `exit`) and `~/.bash_logout` is not run. The message of the day is shown before the start files, as `sshd`
  does; `Last login` is not shown.
- If your start files set their own prompt program (a `PROMPT_COMMAND` that sets `PS1`, or a read-only `PS1`), that
  prompt wins over the one of `shld`.
- The prompt runs a subshell of bash (a fork, no program) to clean the directory name.
- A macOS host keeps only about 1 KB of the keys typed before its shell reads them; the rest is lost, with plain `ssh`
  too.
- Inside a session a host name with a character outside `[A-Za-z0-9._:@%[]-]` (or one that starts with `-`) is refused
  with status 2. Use `--plain` for such a name.

On macOS, `ssh host &`, then `fg`, then typing the passphrase shows the passphrase in clear text, with plain `ssh` as
well as with `shld`. Do not start a connection that asks for a passphrase with `&`.

## Promises

What the finished tool will do. The first line already holds for the code that exists: `shld` has no dependency but
`libc` and opens no network connection of its own.

- No telemetry, no account, no update check, no network except through `ssh`.
- SSHield does not hide the session from the system operator and does not suppress the operator's logs (login, audit).
  Only your own shell history can be switched off with `--no-history`, and the tool reports that.

## Check

    sh scripts/check.sh

Needs Rust 1.101.0 (`rust-toolchain.toml`), `cargo-deny` and `uv`.

Process: see [CONTRIBUTING.md](CONTRIBUTING.md). Agents: [AGENTS.md](AGENTS.md). License: MIT.
