# SSHield

**Work in progress, not usable yet.** Today there is only the test lab and a `shld --version` command. Names, options
and behaviour may still change.

SSHield (binary `shld`) will be a wrapper around the real OpenSSH client. It will start a normal SSH session and add comfort
around it. Its tagline: a guarded SSH session, with your shell comfort, a verifiable record of what you did, and no files
of ours on the host. It is meant mainly for defensive work on customer systems. Authorised offensive engagements use the
same features and get none of their own.

## Promises

What the finished tool will do; no feature exists yet.

- No telemetry, no account, no update check, no network except through `ssh`.
- SSHield does not hide the session from the system operator and does not suppress the operator's logs (login, audit).
  Only your own shell history can be switched off with `--no-history`, and the tool reports that.

## Run

    cargo build
    target/debug/shld --version

## Check

    sh scripts/check.sh

Needs Rust 1.101.0 (`rust-toolchain.toml`), `cargo-deny` and `uv`.

Process: see [CONTRIBUTING.md](CONTRIBUTING.md). Agents: [AGENTS.md](AGENTS.md). License: MIT.
