# SSHield

SSHield (binary `shld`) is a wrapper around the real OpenSSH client. It is made for authorised, mainly defensive work
on customer systems. It starts a normal interactive SSH session and behaves like plain `ssh` while you work in it. On
top of that it gives you a prompt with colours, a root shell with one word (`shsu`), and three modes: `--ir` for
incident response, `--no-history` and `--tmux`. The aim is a guarded SSH session, with your shell comfort, a verifiable
record of what you did, and no files of ours on the host.

## State

Work in progress. There is no release. Names, options and behaviour may still change.

Built: the session, the prompt and the start of the shell on the host, `--ir`, `--no-history`, `--tmux`, `shsu`, the
record of each session with its receipt at the end, and `shld ls` and `shld verify`. The host key notice and the
binding of a case to host keys are built too, see "The host key and the case". Planned and not built: the filter for
control sequences of the host, notes, reports, the clock check and file transfer.

## Install from source

You need Rust 1.101.0 (`rust-toolchain.toml`) and an OpenSSH client (`ssh`) in `PATH`.

    cargo build --locked
    target/debug/shld --version

## First use

    target/debug/shld user@host

`shld` takes the arguments of `ssh`. It logs in with `ssh` and opens the session. OpenSSH does the authentication:
what `ssh` asks for at the login (passphrase, password) never passes through `shld`. What you type in the session does
pass through its memory, a key or a `sudo` password too. None of it is stored.

On a host with bash and `base64` you get a prompt with two lines, `╭─ user@host  ~/path` and `╰─❯`. Type `exit` to end
the session. `shsu` gives you a shell as root. `shld --plain user@host` runs `ssh` as it is.

## Options

| Option | What it does |
|---|---|
| `--version` | Prints the version. |
| `--plain` | Runs `ssh` as it is, with your arguments. Goes in front of the host. |
| `--ir` | Incident response: changes as little as possible on the host. |
| `--no-history` | The shell history of the host stays untouched. |
| `--tmux NAME` | Starts or attaches a `tmux` session on the host. |
| `--case NAME` | Puts the record of this session into the case NAME (default: `default`). |
| `--no-record` | Records nothing. The receipt says so. |
| `ls [--case NAME]` | Lists the recorded sessions. Only as the first word. |
| `verify SESSION` | Checks a record against its seal. Only as the first word. |
| `shsu` | Not an option: a function in the shell on the host, a root shell through `sudo`. |

`--ir`, `--no-history` and `--tmux NAME` need an interactive session. A command line that goes to plain `ssh` ends
with status 2 and `shld: NAMES needs an interactive session on a terminal, and this command line runs plain ssh`
(`need` when more than one name is given). `--no-history` cannot be combined with `--tmux`, and `--tmux` cannot be
combined with `--ir` (status 2). Each of the three modes ends with status 2 and a line that says why where the host
cannot keep its promise: there is no fallback to a plain session for `--ir` and `--no-history`.

## The session

- **Pass-through.** A command line that is not an interactive session goes to `ssh` unchanged: a remote command,
  options such as `-N`, `-T` or `-W`, no terminal on stdin, stdout or stderr, or a configuration with `RemoteCommand` or
  `RequestTTY no`. So does everything after `--plain`.
- **The start.** On a host with bash and `base64`, the session ends at a bash that `shld` starts. The start file for it
  comes over the same channel. Nothing is written on the host. The bash reads the start files of a login shell as `sshd`
  would (`/etc/profile`, then the first of `~/.bash_profile`, `~/.bash_login`, `~/.profile`). It shows the message of
  the day first, unless `~/.hushlogin` exists. A bash 3 on a system that reports no size for a pipe (every bash 3 on
  Linux) cannot take the start file this way: you get the plain session with a line that says why; with `--no-history`
  the session ends with status 2. A bash 3 on macOS works.
- **The prompt.** It has two lines, `╭─ user@host  ~/path` and `╰─❯`, in colour (root: user name and `❯` in red). After a
  command that failed, its status stands in red before the `❯`. Where bash does not count UTF-8, the signs are ASCII.
  `NO_COLOR` switches the colours off. The path, the user name and the host name are cleaned: a control character or an
  invisible one (soft hyphen, zero-width and direction marks, line and paragraph separators, the word joiner and its
  neighbours, the byte order mark, tag characters) shows as `?` and no name runs anything. Umlauts, CJK and emoji stay
  as far as the locale of the host knows them (on CentOS 7 an emoji shows as `?`). If your start files make `LC_ALL`
  read-only, the prompt is whole all the same, but in these names every character that is not ASCII shows as `?`,
  umlauts too. A read-only `IFS` or a read-only name like `x` in your start files changes nothing in the prompt. A start
  file that defines a function `builtin` which does not pass its arguments on breaks the prompt (names and path empty, no
  status); with `--no-history` the session is then refused after 30 s (status 2) and the history stays untouched.
- **Comfort.** `ls` and `grep` get colour. The readline settings for coloured completion, `show-all-if-ambiguous` and
  search with the arrow keys from the start of the line are set. Your own start files, `~/.inputrc` or an alias of yours
  win over all of this. If your start files make `PS1` read-only or set it in `PROMPT_COMMAND`, your prompt stays.
- **The login shell.** When the login shell is another one (zsh, fish), one line says `shld: using bash instead of
  NAME`.
- **Keys typed early.** Keys typed while the host starts are held (64 KB) and arrive in order afterwards. Without a
  mode the keyboard is held for 5 s at most. A host whose start files take longer than that while you type (a `~/.bashrc`
  that sleeps, a slow `NSS` lookup) gets what you typed as it is, and when it then answers it gets a plain session
  without prompt and colours: what you typed went to the first shell and is not run again. Type nothing and the prompt
  comes, however late (one line at 10 s says that the host has not answered yet). With `--ir` or `--no-history` the
  keyboard is held until the prompt is there, for 30 s at most (then `shld` ends with status 2): a start file that asks
  a question cannot be answered. Ctrl-C is not held: it goes to the host at once, what was held is dropped, and the start
  is over: with `--ir` or `--no-history` `shld` ends with status 2, without a mode the connection ends with the status
  of `ssh` (255 measured) and there is no plain session.
- **Fallback.** Where the start does not work, you get a normal session and one line that says why (`shld: bash cannot
  be started on this host: plain session without prompt and colours`). With `--ir` or `--no-history` there is no
  fallback: status 2.
- **Start files run once more.** The login shell of `sshd` (bash from Debian or Red Hat) reads `~/.bashrc` for the start
  command, as it does for a command of plain `ssh`. With `shld` the interactive bash reads it a second time, so a
  `~/.bashrc` runs twice where plain `ssh` runs it once (with `--ir` once, as the bash of the tool reads no start file).
  The bash that the tool starts for its own checks and for the payload is started with `--norc` and does not read it.
  The time of a slow `~/.bashrc` is paid twice.

## `--ir`

Incident response: change as little as possible on the host.

The bash starts in a clean environment (`env -i`; `HOME`, `USER`, `LOGNAME`, `SHELL`, `TERM`, `LANG` and
`SSH_CONNECTION` of the login; the `PATH` `/usr/sbin:/usr/bin:/sbin:/bin`). It reads no start file (`/etc/profile`,
`/etc/bash.bashrc`, `~/.bashrc`, `~/.profile`, `~/.bash_profile`, `BASH_ENV`, `ENV`) and shows no message of the day.

The history of the host is kept whole. Bash would cut `~/.bash_history` to 500 lines at the end of the session. So the
room for the history is set to 2 000 000 000 lines (a negative value means no limit only from bash 4.3; this one is
right from 4.2). The history is appended, not rewritten, so that two logins at once keep each other's lines. Measured
on bash 4.2, 5.1 and 5.2, with a history that has time stamps, when the session ends by `exit`, by `~.` and by `SIGKILL`
of the tool: the old file is a byte-exact prefix of the new one, and the new lines follow.

It needs bash 4 or newer on the host. Bash 3 is refused with status 2.

Limit: `sshd` first starts the login shell of the account with the start command. When that shell is a bash that Debian
built, it reads `~/.bashrc` (not `BASH_ENV`) when `sshd` runs it, before `shld` can do anything. That is the host, and it
is the same without `shld`. A login shell such as `sh` or `dash` does not do it.

## `--no-history`

The shell history of the host stays untouched: the same bytes and the same modification time, from the login to the end
of the session (`exit`, `~.`, `SIGKILL` of the tool).

How: the history file (`~/.bash_history`, the one that `HISTFILE` names in the environment, or the one a start file
names) is read into memory, so that arrow up still finds its lines. `HISTFILE` is removed before the start files run,
because bash cuts the file at once when a start file sets `HISTFILESIZE` while `HISTFILE` is set. It is removed again
as the last entry of `PROMPT_COMMAND`, in a form that an alias or a function `unset` of the host does not change. At the
start one line says `shld: shell history is NOT written on this host (--no-history); logins and audit logs still are`.

If `HISTFILE` is set and read-only, or `PROMPT_COMMAND` is read-only (set or not), the promise cannot be kept. `shld`
ends with status 2 (`HISTFILE is read-only`, `PROMPT_COMMAND is read-only`).

Limits:

- A start file or a prompt command of the host that writes history by itself, to a file of its own (`HISTFILE=~/h;
  history -a`, `history -a ~/file`), is not stopped. A `history -a` of the host in `PROMPT_COMMAND` runs before our entry
  (which is the last one) and still writes when a file sourced in the session sets `HISTFILE`.
- A start file that sets `HISTFILE` itself and then `HISTFILESIZE` cuts that file, as it does without the tool. This
  holds for a file that you source in the middle of the session as well: after `HISTFILE=~/.bash_history` and
  `HISTFILESIZE=...` in one sourced file the history file is cut at once, before the prompt command can take `HISTFILE`
  away again.
- `HISTFILE=...; exit` on one line writes the history at the exit: the prompt command does not run in between.
- A start file that ends the shell, or runs another program with `exec`, gives no prompt. After 30 s at the latest (or
  when the channel ends) `shld` ends with status 2.
- Logins and audit logs of the host (`sshd`, `auth.log`, `auditd`) are not touched.
- It cannot be combined with `--tmux`: the shells inside `tmux` are not started by `shld` and write their history.

## `--tmux NAME`

NAME has letters, digits, `-` and `_`. Once the prompt is set up, `tmux new-session -A -s NAME` is the first command.
One line before it says `shld: tmux session NAME (new): keeps running on this host until you end it` (or `(existing)`).
An existing session is attached as it is: same windows, same options.

When you detach or end it, you are at the prompt of `shld`. The session stays on the host, also when the connection is
lost.

- Without `tmux` on the host, one line says `shld: tmux is missing on this host: session without it`.
- Inside `tmux` already (`$TMUX` is set): `shld: already inside tmux: NAME is not started`.
- When the host falls back to a plain session, its line ends with `; tmux was not started`.
- The shells inside `tmux` are the ones of `tmux`: they have the prompt and the history of the host, not those of `shld`.

## `shsu`

A function in the shell that `shld` starts: a root shell through `sudo`, with the same prompt, colours and modes.

- `shsu` gives a shell as root. `shsu -u NAME` gives the shell of another user (NAME is not empty and does not start
  with `-`; it goes to `sudo` as one word). Other arguments print `usage: shsu [-u NAME]` and give status 2.
- It runs `sudo -H bash --norc -c '...'` with the `sudo` of the host and returns the status of the second shell. `exit` or
  Ctrl-D leads back to the old prompt. Ctrl-C, Ctrl-Z and `&` work as with `sudo -i`. `shsu` inside a `shsu` shell works
  (root to another user).
- OpenSSH and `sudo` do the authentication. You type the password at the prompt of `sudo`. It goes through `shld` like
  any other key and is not stored. Nothing is held while you type it: the tool holds keys only from the signal of the
  new bash to its answer.
- In the second shell, `--ir` gives a clean environment (`HOME`, `USER`, `LOGNAME`, `SHELL` of the target user, no start
  files, the history kept whole; bash 3 is refused). `--no-history` leaves the history file of that user untouched. If
  the promise cannot be kept (`HISTFILE` or `PROMPT_COMMAND` read-only), one line says so and the second shell ends with
  status 1: you are back at the first prompt, the session goes on. Without `--ir` the start files of a login shell run
  as with `sudo -i`. `--tmux` does nothing in the second shell. There is no message of the day.

How the start works:

1. `shsu` makes a new random identifier, tells the tool (`REQ`), and `sudo` starts a bash that waits for the start file.
2. While `sudo` asks for the password, the keyboard goes to the host unchanged.
3. When the bash is ready, it sends a signal (`RDY`) with the identifier. The tool holds the keyboard (64 KB, 5 s), sends
   a random word of 32 hex digits and a `%`, no line break, and the bash reads up to the `%` and answers with the last 32
   characters of what it read.
4. Only then the tool sends the start file.

The word comes first because a start file of about 17 KB sent to a `sudo` prompt costs password attempts and can reach
the prompt. This was measured with `sudo` 1.9.16 and `pwfeedback`. The word alone cost none.

What you type right after `shsu`, before the prompt of the new shell, is dropped: the bash reads it together with the
word (up to the `%`), as `sudo` drops keys that were typed ahead of its password prompt. A `%` among those keys, or an
answer that is not the word, ends the request like a fake `RDY` (see below), and you start `shsu` again. An Enter typed
ahead after a `%` ends the read of the payload early: the new shell checks the length of what it read, and when it is
short it gives the terminal back, says `shld: keys typed ahead cut the start short, no shell was started` and ends with
status 1. No shell of root comes up, so `--ir` and `--no-history` keep their promise.

A program that fakes `RDY` while you type the password gets nothing:

- If no right answer comes within 5 s, or the answer has the wrong length, the tool drops what it held, sends Ctrl-U (a
  half typed password is cleared), says `shld: unexpected ready signal, nothing was sent to it: press Ctrl-C and start
  shsu again` and closes the request. The request stays closed: a second `RDY` of it counts for nothing. The real bash
  gives up after about 6 s and `shsu` ends with status 1.
- If `sudo` ends while the keyboard is held (after a fake `RDY`, by its own time limit for the password), what was held
  is dropped and Ctrl-U is sent. A password with its Enter never reaches the prompt or the history.
- A request counts for 120 s, a signal counts once, and a request needs a session that is up.

Limit: it needs a `sudo` that may run `bash` as the target user, and `bash` and `base64` on the host.

## What stays visible on the host

`shld` writes no file of its own on the host. The host still sees a login and what you do in it.

- Logins and audit logs of the host (`sshd`, `auth.log`, `auditd`, `wtmp`, `lastlog`) are written as for plain `ssh`.
  `shld` does not hide the session and does not suppress these logs.
- Your shell history is written as usual. Only `--no-history` switches it off, and the tool says so at the start.
- `shsu`: `sudo` writes the whole command line into its log and into `auth.log` or the journal. That line holds the start
  part of the second shell (about 0.7 KB, no secret; the start file itself is not in it) and the random identifier. The
  host sees that `shsu` was used, as it sees `sudo -i`.
- `--tmux`: the `tmux` session and its server stay on the host until you end them, and `tmux` makes its socket in
  `/tmp/tmux-UID`.
- The directory of the shared connection is on your machine, under `/tmp`, not on the host.

## Known limits and differences to plain `ssh`

All of these are measured in the lab (`lab/`) or follow from the code.

The connection:

- `shld` logs in with `ssh` once and then runs the session over a shared connection of its own (a control socket in a
  directory under `/tmp`). Because of that the escapes `~C` and `~&` answer with the refusal of OpenSSH for shared
  connections (`~C escape not available to multiplexed sessions`, `~& escape not available to multiplexed sessions`).
- The last line of a session reads `Shared connection to HOST closed.` instead of `Connection to HOST closed.`.
- `LocalCommand` runs once, at the login, not again for the session.
- A `Match exec` in your `ssh_config` runs more than once per start: `shld` asks `ssh` for the configuration, logs in,
  and starts the session, and each of these reads the configuration.
- `ssh` is taken from the absolute directories in `PATH` only. Relative and empty entries are skipped, and so is a
  program that is `shld` itself.
- Inside a session a host name with a character outside `[A-Za-z0-9._:@%[]-]` (or one that starts with `-`) is refused
  with status 2. Use `--plain` for such a name.
- Large input is slower than with `ssh` on macOS (10 MB: 15.7 s against 4.2 s in the lab). Nothing is lost.
- After the start file has been sent, `ssh` is not at the start of a line: `~.` as the very first keys works only after
  Enter.

Signals and kills:

- A signal sent to the tool during a session (SIGHUP, SIGINT, SIGQUIT or SIGTERM) goes on to its `ssh`, and the tool ends
  by the same signal (status 129, 130, 131 and 143), where plain `ssh` ends with 255. At the login it is different for
  SIGINT and SIGQUIT: Ctrl-C at the password or passphrase prompt ends with 255, as with `ssh`. SIGHUP and SIGTERM end
  the tool by the signal at the login too.
- `kill -INT` or `kill -QUIT` sent to `shld` alone, during the login, is not passed on to the login `ssh`. SIGTERM and
  SIGHUP are. Ctrl-C at the keyboard works as with plain `ssh`.
- After a hard kill of `shld` (`kill -9`) of the main process during a session, the process that holds the session ends
  the shared connection (`ssh -O exit`) and the login on the host with it, with its port and agent forwardings. The login
  is gone from the host after 0.3 to 0.8 s in the lab (also with a full-screen program, a stopped session, a remote
  process that ignores SIGHUP, and a hanging network), as after `kill -9` of plain `ssh`. The session `ssh` and that
  process also end when the caller blocks SIGHUP. The call has no terminal and ends after 5 s at the latest.
- The shared connection stays for up to 60 s (`ControlPersist=60`) when the process that holds the session is killed too
  (`kill -9` of the whole process group, or of both), when `shld` is killed in the moment between two sessions (the
  handshake falls back to a plain session) or in the moment between the login and the start of the session, and where
  the call cannot be made.
- `kill -9` of `shld` while the login asks for a passphrase or a password leaves the login `ssh` alive on the terminal.
  It still reads what you type. If you answer, it logs in and stays as the shared connection for 60 s.
- A hang-up that arrives in the few instructions before the first wait of the process that holds the session is seen
  only when `ssh` ends (it ends by the same hang-up in practice).
- The directory under `/tmp` stays until the next start of `shld`, which removes it once it is older than 10 minutes.
- `shld` sets the core limit to 0 (the soft limit; the hard limit stays) when a session starts, so no core file holds text
  of the session. The `ssh` of the login, of the shared connection and of the session, and the programs that they start
  (`ProxyCommand`, `LocalCommand`), inherit it. Where core dumps go to a program (`core_pattern` with a pipe), that
  program decides: the kernel does not apply the limit there. Pass-through to plain `ssh` keeps the limit of the caller.

The shell on the host:

- The bash of the session is a login shell for its start files, but `shopt login_shell` says `off`: `logout` does not
  work (use `exit`) and `~/.bash_logout` is not run. The message of the day is shown before the start files, as `sshd`
  does. `Last login` is not shown.
- If your start files set their own prompt program (a `PROMPT_COMMAND` that sets `PS1`, or a read-only `PS1`), that
  prompt wins over the one of `shld`.
- The prompt runs a subshell of bash (a fork, no program) to clean the directory name.
- A macOS host keeps only about 1 KB of the keys typed before its shell reads them. The rest is lost, with plain `ssh`
  too.
- When the host leaves mouse, focus, paste or keyboard modes, or the second screen, switched on, `shld` does not switch
  them off yet, the same as plain `ssh`.
- A host with `Defaults requiretty` in its `sudoers` is not tested with `shsu`.

On macOS, `ssh host &`, then `fg`, then typing the passphrase shows the passphrase in clear text, with plain `ssh` as
well as with `shld`. Do not start a connection that asks for a passphrase with `&`.

## The record

Every session is recorded, unless you start it with `--no-record`. The record is a folder on your machine:

    $XDG_DATA_HOME/sshield/cases/CASE/SESSION/      (without XDG_DATA_HOME: ~/.local/share/sshield/...)

CASE is `default` or the name from `--case`. SESSION is the time of the start, the host and four hex digits. The folder
holds `stream.raw` (the exact bytes that the host sent to your terminal), `stream.idx` (when each block arrived) and
`events.jsonl` (the timeline: the start, each command with its text, status, directory, start and end, warnings, the
end and the seal). Folders are 0700 and files 0600. A store inside iCloud Drive, `~/Library/CloudStorage`, `~/Dropbox*`
or `~/OneDrive*` is refused; that list is checked by name and is not complete, so keep the store on a local disk
yourself.

**What may be in it.** Everything that the screen showed, secrets too: a password that the host echoed, a key that you
printed, the output of `env`. `stream.raw` keeps everything as the host sent it, including the echo of each command
line. The text of each command in the timeline comes from the shell history of the host and is kept as the history has
it, except for these shapes, which are replaced by `[redacted:RULE]`: private keys, AWS, GitHub, Slack and Google keys,
JWT, the line after `Authorization:`, the password in a URL, the value after a name that ends in `password=`,
`passwd=`, `token=` or `secret=` (any case), and `-p<value>` after `mysql` (so `mysql -psecret` is in the timeline as
`mysql -p[redacted:mysql-password]`). The list can miss secrets. A password that you type at a prompt without echo is
not in the record, unless the host prints it back. Treat a record as you treat the customer data it came from.

**Deleting is your job.** The tool never deletes a record. A case is a folder. Remove it with your own tools when the
work is over and the customer's rules say so.

**Reading it.**

    shld ls [--case NAME]      one line per session: ID START DURATION HOST CASE COMMANDS STATE
    shld verify SESSION        checks the record; SESSION is the ID, a unique beginning of it (4 characters or more), or `last`

`STATE` is `running` (the session is open), `sealed`, `login failed`, `unsealed` (the tool ended without sealing, for
example after a kill) or `incomplete` (sealed, but bytes were dropped or a write failed). `verify` prints the verdict
on the first line, then `session ID` (the record that it checked: `last` and a beginning of a name are written out)
and, when it has one, `seal HASH`. It ends with status 0 for `sealed, intact`, 1 for `altered: PLACE`, 3 for
`unsealed (ended abruptly), chain intact`, 4 for `sealed, incomplete: ...` and 2 when it cannot check (a session that
is still running, or a name that does not fit).

**What the seal proves and what it does not.** Each line of `events.jsonl` holds the hash of the line before it, and the
last line (`seal`) holds the hashes of `stream.raw` and `stream.idx`. `verify` finds a changed, removed or added byte
in them. It does not prove that the record is true, and it does not prove the date. Whoever controls your machine can
change the record and write a new seal. The seal helps only if you gave it to someone else before (the receipt prints
it: keep it separately).

**Known limits of the record.**

- The timeline comes from marks that the shell on the host sends. Root on the host can forge them, and so can a program
  of your user that reads the output of the session (`script`, `tmux`) and learns the current mark. The raw bytes and the
  local times stay. The mark carries an identifier that is in `stream.raw`: it is worth nothing after the session.
- The receipt states what the tool did itself (what it sent, what it asked the host to start). Numbers that come from the
  host are named so: `N commands (host report)` and `the host reported N requests for a shell with sudo (shsu)`. A host
  that knows the mark word can make these numbers larger; the receipt never says that `sudo` ran.
- A store on a full disk can leave an empty session folder: the folder is made before the first write.
- A change inside the seal line itself (the last line of `events.jsonl`) is noticed only when you compare the seal value
  that the receipt printed at the end of the session with the one you noted.
- A command line that the shell keeps out of its history (`HISTCONTROL=ignoreboth`: a leading space or a repeat) is in
  the timeline with the text `null`. On bash 4.2 (CentOS 7) the start of a command comes from the Enter key, not from a
  mark.
- Lines that you paste in one go into bash 5.1 or later (bracketed paste is on there) run one after the other with no
  prompt between them. Each is a command of its own with its own text from the history. Only the last one has a status;
  the others ended when the next began, their status is `null` (the shell says it at the prompt only). If the history
  keeps a line out (a repeat with `HISTCONTROL=ignoredups`), that command has no text; if it holds the whole paste as one
  entry, only the first command has that text and the others have none. If a mark of such a paste is
  lost, the number shows it and the timeline says `gap` with the cause `a command may be missing`; the timeline goes on
  with the numbers of the shell, and a copy of old output (a lower or equal number) changes nothing.
- `timeline: full` is given only when the tool knows of no way in which a command could be missing. Lines that you type
  before their prompt (a paste, a fast hand) are one such way on a host without `C` marks (bash before 4.4): the shell
  reads them from its input and nothing announces them. The record then has `timeline: gap` with a `cause`, and the receipt
  says `timeline: may be incomplete`. A line that was typed ahead and whose prompt comes is a command with its text and
  `start_source: ahead`: its start is the end of the prompt before it, so it is not exact. An Enter that came while a command
  ran is counted as typed ahead in such a shell even when it answered a program (a password). The first key that you press
  after the next prompt tells the two apart: when the shell had found a line in its input it writes it to the screen again
  with a line feed right after the prompt, so your key counts as one more line typed ahead; when no line feed came, nothing
  was waiting and the Enters settle (Ctrl-D and every other key do the same). Nothing is guessed at the end of the session:
  if it ends while lines that were typed ahead are still counted (an `exit` that waited, a cut connection, or a prompt
  where you pressed no key), no command is made up for them and the record says `gap` with their number. What
  is not seen: a key of yours that arrives between the prompt and that line feed; in a shell with `C` marks, lines typed
  during a command whose marks then stop for good (`PS1` changed in the same paste); a mark that is lost on the way (the
  reader does not lose marks, a broken or forged stream does).
- Control sequences of the host are not filtered yet: they act on your terminal as they do with plain `ssh`. The filter
  comes with T3b.
- If the disk under the store hangs (a network drive), the session hangs with it. Keep the store on a local disk.
- `stream.raw` stops growing when less than 1 GB is free on the disk or it reaches 2 GB. The session goes on; a warning
  in the record and the receipt (`incomplete`) say so.

**A host named like a command.** `ls` and `verify` are commands only as the very first word. `shld -- ls` (or
`shld -p 22 ls`: any option before the name works) opens a session to a host named `ls`. The same holds for `get`, `put`, `facts`,
`diff`, `note`, `out`, `play` and `report`: `shld -- note` connects to a host named `note`.

## The host key and the case

OpenSSH checks the host key and keeps `known_hosts`. `shld` only looks at the key that `ssh` was offered (it starts a
small helper of itself through `KnownHostsCommand` for that, with `ssh` 8.5 or later) and never weakens or replaces the
check: `StrictHostKeyChecking`, your `known_hosts` and your own `KnownHostsCommand` stay as they are. Without the helper
(an older `ssh`, a `KnownHostsCommand` of your own, or `FingerprintHash md5`) the session runs as before and the receipt
says why.

After a successful login the tool compares the key with the keys that the case has seen:

- **known**: the key is in the case already. Nothing is shown.
- **new**: the case has not seen this host. The key is remembered in the case.
- **changed**: the host is in the case with another key of the same type. The tool shows the old and the new
  fingerprint, the date of the old one and a short note, then asks `Continue? [y/N]`.
- **other type**: the host is in the case with a key of another type (a host has one key per type). The tool says so
  and asks `Continue? [y/N]`; after a yes the key is remembered next to the other one.
- **unknown**: no key was read, or the case file is broken. Nothing is asked and nothing is learned.

A case binds by the key, whatever the host is called: a key that the case already knows for another name asks `Continue
in case NAME? [y/N]` before it is bound to the new name. Only `y` or `yes` is yes; Enter, end of input and an over-long
line (the rest of that line is thrown away, so it never reaches the shell) are a no. A yes counts only for what the
question showed: when another session changes the case while the question is open, the key is decided again from the
file as it is then, with a second `hostkey` event, and a new question when one is due. After three such rounds the key
is not accepted (status 255, the record says `case changed during the question, host key not accepted`), so no session
opens on a changed key without a yes. A no ends the connection with status 255, the record says `host key not confirmed`
or `case not confirmed`, and nothing is learned. Ctrl-C, SIGTERM and SIGHUP during the question are no answer: they end
the tool as they end it at any other time, and the record does not say that you refused. The question reads from the
terminal, and Ctrl-Z stops the tool there as in any program. With `--no-record` nothing is learned and nothing is
written, and a failed login never asks.

Each session with a key has a `hostkey` event in its timeline with the key type, the fingerprint and the state, and one
more for each time the decision was made again.

Limit: the question comes after the login, as in `ssh` with `StrictHostKeyChecking no`, where the login is sent before
you see the key. With `StrictHostKeyChecking yes` or `ask`, OpenSSH itself refuses or asks before the login.

## Not built yet

The subcommands `get`, `put`, `facts`, `diff`, `note`, `out`, `play`, `report` and the options `--facts`, `--no-facts`
and `--no-filter` end with `shld: NAME is not available yet` and status 2, before anything is started.

## Promises

What the finished tool will do. The first line already holds for the code that exists: `shld` uses four crates
(`libc`, `serde`, `serde_json`, `sha2`) and no other, and opens no network connection of its own (the lab checks that `shld`, `shld ls` and `shld verify` make no
socket call except on a Unix socket).

- No telemetry, no account, no update check, no network except through `ssh`.
- SSHield does not hide the session from the system operator and does not suppress the operator's logs (login, audit).
  Only your own shell history can be switched off with `--no-history`, and the tool reports that.

## Check

    sh scripts/check.sh

Needs Rust 1.101.0 (`rust-toolchain.toml`), `cargo-deny` and `uv`. The lab in `lab/` compares Ctrl-C, Ctrl-Z, `fg`, a job
in the background, window resize and the terminal modes after the session with plain `ssh`, on macOS and in a Linux
container, and runs the tool on real Linux systems in containers (`lab/hosts.py`, `lab/residue.py`, `lab/latency.py`, `lab/throughput.py`).
How to run it: [CONTRIBUTING.md](CONTRIBUTING.md).

Process: see [CONTRIBUTING.md](CONTRIBUTING.md). Agents: [AGENTS.md](AGENTS.md). License: MIT.
