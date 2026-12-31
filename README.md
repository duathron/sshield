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
  plain ssh` (`need` when more than one name is given). With `--ir` the bash reads no start file and shows no message of
  the day.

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
- After a hard kill of `shld` (`kill -9`), the session `ssh` and the process that holds the session end by themselves,
  also when the caller blocks SIGHUP (measured: gone after 2 s). The shared connection stays for up to 60 s
  (`ControlPersist=60`; measured: still there after 10 s, gone after 70 s), and port and agent forwardings of the login
  live as long as it does. Its directory under `/tmp` stays until the next start of `shld`, which removes it once it is
  older than 10 minutes.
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
