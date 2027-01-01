# Contributing

Agents and humans: read [AGENTS.md](AGENTS.md) first.

## Process

1. Pick one item from `features.json` (one part). Write a short plan.
2. Branch from `main`. Build the part. Run `sh scripts/check.sh`.
3. Run `python3 -I scripts/tier.py origin/main`. It prints LIGHT or HIGH from the changed files.
4. Open a PR. Fill every field of the PR template, including the tier line.
5. Merge only via PR with the required check `check` green. No direct push to `main`, no force-push.
6. After the merge, flip the item's `status` in `features.json` to `passing` only if its smoke test passes on `main`.

## Test lab

The lab (`lab/`) runs the 19 terminal cases against real `ssh` and against deliberately broken stand-ins. Python 3.12+,
standard library only; the lab tests need `pytest` (`uv sync --locked`).

macOS (own `sshd` on `127.0.0.1`, clean `HOME`, nothing of your own ssh setup is used):

    uv run pytest -p no:cacheprovider lab/tests
    python3 lab/run.py --server loopback --target ssh
    python3 lab/matrix.py --server loopback

Container (Linux, `sshd -i`, no network, source mounted read-only):

    docker build -t sshield-lab -f lab/Dockerfile lab
    docker run --rm --network none -v "$PWD":/work:ro -w /work -e PYTHONDONTWRITEBYTECODE=1 sshield-lab python3 -m pytest -p no:cacheprovider --timeout=30 lab/tests
    docker run --rm --network none -v "$PWD":/work:ro -w /work -e PYTHONDONTWRITEBYTECODE=1 sshield-lab python3 lab/run.py --server inetd --target ssh
    docker run --rm --network none -v "$PWD":/work:ro -w /work -e PYTHONDONTWRITEBYTECODE=1 sshield-lab python3 lab/matrix.py --server inetd

CI runs the same steps in the jobs `linux-lab` and `macos-lab`, next to `rust`, `linux-tests` and `macos-tests`; the
single required check `check` is red unless all five jobs ended with `success`. On a pull request all five run; on a push
to `main` only `rust` runs (the branch rule `strict` makes a pull request test the tree that the merge gives), and `check`
accepts `skipped` for the other four on that event only. The tier check is the job `tier` of `tier.yml`.

The jobs run their parts side by side, each part with its own process table or its own machine:

- `linux-tests`: two jobs of three containers each. `lab/shard.py` deals every test file to one of six shards;
  `scripts/parallel.sh` starts the containers (`scripts/ci-linux.sh shard K/6`) and is red when one of them is.
- `linux-lab`: `lab/matrix.py` in one container and the other runs (`scripts/ci-linux.sh runs`) in another.
- `macos-tests`: two legs on two machines. `shared` runs five workers side by side (`ONLY=shared SHARDS=5`); `exclusive` runs
  the files that read the process table of the whole machine alone (`EXCLUSIVE` in `lab/shard.py`, the one list).
- `macos-lab`: one step after the other; these runs read the process table of the whole machine, so they cannot run side
  by side. With the two legs of `macos-tests` these are three macOS jobs in all, which is the limit to keep.

Before a push that touches `src/` or `lab/`: run `sh scripts/check.sh` and `sh scripts/lab-macos.sh`. `scripts/check.sh`
does not run `lab/tests`. `scripts/lab-macos.sh` runs all files of `lab/tests` as the `macos-tests` job does (3 shards by
`lab/shard.py`, then the exclusive files alone, `--timeout=30`, no `tmux` in `PATH`; `ONLY=shared` or `ONLY=exclusive` runs
one of the two groups) and takes about as long as CI (a few minutes); it ends with the counts and exits 1 for a red shard
or one with no test. `sh scripts/lab-macos.sh lab/tests/test_x.py` runs only the files you
name. A new or changed lab test runs 20 times in a row with no red on a slow machine: `sh scripts/lab-macos.sh --slow
lab/tests/test_x.py` (background priority, about 8 times slower than CI), or `for i in $(seq 20); do taskpolicy -b uv run
pytest -p no:cacheprovider --timeout=30 lab/tests/test_x.py -k name || break; done`. Wait for an end mark that the typed
line does not contain, or for a state; never for a loose prompt pattern (`$ `, `[$%] `) and never for a time, unless the
time is what the test measures (then say why and keep a margin).

### Host lab: real systems as hosts

The host lab runs `shld` against real Linux systems, each in a container without a network: Debian 12 and 13, Ubuntu
22.04 and 24.04, AlmaLinux 8 and 9, CentOS 7 (from its vault), Kali, and Alpine (no bash). Python 3.12+, standard
library only. It needs `docker`, `tmux` on this machine, `ssh` and `target/debug/shld` (`cargo build --locked`). The
client runs on this machine in a pane of a private `tmux` server; the way in is `docker exec ... sshd -i`, so no port is
open. Keys are made for each run in a directory under `/tmp`; none is in the repository or in an image.

    python3 lab/hosts.py --build-only      # the images: the only step that uses the network (about 2 min in all)
    python3 lab/hosts.py --parallel 3      # H1: the checks of every mode on every system, then the null controls
    python3 lab/residue.py --parallel 2    # R1: what a session leaves on the host, ssh against shld, per way to end
    python3 lab/latency.py                 # L1: the login time against plain ssh, with a round trip added

- Modes: `hostlab.MODES` is the one list (`plain`, `--ir`, `--no-history`, `--tmux`). `--modes plain,ir` and `--hosts
  debian13,centos7` choose a part. `plain` runs on all systems and both accounts (`lab` and `root`); the other modes
  run on the systems in `hostlab.MODE_HOSTS`. On Alpine `--ir` and `--no-history` end with status 2, and `--tmux` gives a
  plain session. `shsu` is checked in `plain` mode on the account `lab`, which gets `NOPASSWD` in the container.
- `residue.py` runs on Debian 13 and CentOS 7. For `--no-history` and `--tmux` the difference to plain `ssh` that the
  mode is meant to make is named in `EXPECTED` and printed as such: with `--tmux` the `tmux` server and its socket stay on
  the host (not after `exit`, where only the socket stays), and `--no-history` does not create `~/.bash_history`. A named
  difference that is not there makes the run red, and one that is not named stays a difference.
- Time on a Mac with 10 cores, at the worker numbers of `lab/full.sh` (`hosts.py --parallel 3` and `residue.py
  --parallel 2`, at the same time): `hosts.py` 400 s, `residue.py` 432 s. Building the eight images takes about 2 min.
  Neither step is near 10 min. `plain` runs on every system and the other modes on `MODE_HOSTS`; if a step ever
  takes more than 10 min, `residue.py` keeps its two systems and `hosts.py` drops systems from `MODE_HOSTS`.
- Data goes to `sshield-hosts` in `$TMPDIR`. The scripts stop their containers (`t2-host-*`) when they end or get
  SIGINT, SIGTERM or SIGHUP; they delete nothing else.
- After a change of `lab/hostimage/setup.sh` build the images again (`docker build`, as `lab/hostlab.py` does it).

### Known limit: SIGKILL

The lab cleans up after SIGINT, SIGTERM, an exception and a time limit. Nothing can clean up after its own SIGKILL
(`kill -9`, or a worker that is killed from outside): that leaves the lab directory (keys, in `/tmp/shl-*`; for
`matrix.py` also `shl-matrix-*` in `$TMPDIR`) and, on macOS, possibly the lab `sshd`. Find leftovers with
`ls -d /tmp/shl-* "${TMPDIR:-/tmp}"/shl-matrix-*` and `ps -axo pid,ppid,command | grep 'sshd.*shl-'`. End a leftover
`sshd` by its pid (`kill PID`), then remove its directory. Do not use `pkill`.

## Ending a part: the full run

The last step before the merge, on a clean and committed tree: `sh lab/full.sh PART` (for example `T0`). It refuses
to start with uncommitted or untracked files (ignored files do not count) and with less than 50 GiB free, waits
for CPU headroom only if `SHIELD_WAIT_CPU` names a script (without it, it says so and goes on), runs macOS first
and the container afterwards, keeps the logs in `${SHIELD_LOG_DIR:-$HOME/.cache/sshield-lab}` (outside the repo) and
writes `lab/results/PART.json`: the tree hash and, per step, its exit code and the SHA-256 of its log. The file holds
no user name, host name or path. Commit it as its own commit (`test: PART full run`).

- `sh lab/full.sh --preflight PART` runs only the checks before the start.
- `python3 -I lab/result.py check PART` checks the file against the current tree. `scripts/check.sh` does this for
  every result file the change adds or edits against the merge base with `origin/main`; results already on `main`
  never block a later change. Any change to a tracked file outside `lab/results/` makes the result stale: run it again.
- `SHIELD_RESULT_DIR=<dir>` writes the file somewhere else. It is for test and proof runs only, so that a trial run
  leaves nothing in the working tree. The result that is committed is made without it.

## Tiers

- LIGHT (every changed file matches `LIGHT_RULES` in `scripts/tier.py`; by default only `CHANGELOG.md` and `LICENSE`):
  short plan, CI green, ONE independent review on the PR. It passes at 0 BLOCKER/MAJOR; after 3 review rounds, stop and
  ask the owner. Exception: a LIGHT part with a precise spec (each expected behaviour a test row) and null-controlled
  tests (count by script) is done with builder + CI green; the independent review runs on every 3rd such part or on
  doubt. The diff is still read for every PR.
- HIGH (anything else; default; this includes README.md, all other markdown, the PR template, every file under
  `tests/`, and all of `src/`). Everything below applies:
  - Plan gate only when the map splits the work into 2+ HIGH parts or the owner asks: an independent reviewer (the
    Skeptic) checks the plan against primary evidence in ONE round; findings are folded in, no re-review, then build.
  - PR gates: the independent Skeptic plus a code-security co-gate and an adversarial co-gate. All must approve.
  - A threat-model paragraph in the PR (untrusted input, trust boundary, what an attacker inside the PR could do).
  - Every code/PR gate loop is capped at 5 rounds (review, fix, re-review). At the 5th unclean round, stop and ask the owner;
    never loop silently past 5.
  - Root-cause rule: at the first same-class repeat (a finding in an area that already had a finding in an earlier
    round) stop patching single findings. Check whether the code is reachable from the real entry point, measure every
    bound in the unit the checker reads, run a mutation sweep over every changed line, then one independent gate.
  - One mutation run over the changed lines at part end, judged before the part closes. State "no program code" in the
    PR if there is none.
  - A null control for every witness and a smoke test through the real entry point.
  - Full HIGH rules: P1 surface table filled twice, owner-signed scope + residuals before gate 1, PLAN-SOUND/APPROVE =
    0 BLOCKER/MAJOR.
- Add your own HIGH paths (data writes, credentials, subprocess, network, deploy) to `scripts/tier.py`. A project adds
  LIGHT paths by owner decision only, one test row each in `tests/test_tier.py` (for example a pure-logic module that
  touches no data, credentials, subprocess or network).
- A change to `scripts/tier.py` itself is HIGH reviewed: it decides who gets reviewed.
- Tests are HIGH: a test module can run any code, and one that ends the process with exit code 0 would keep CI green.
  `scripts/check.sh` therefore also requires a junit file with tests that really ran. The reviewer reads tests before
  running them. Never run `scripts/check.sh` on a PR branch you have not read. Never put secrets into the env of the
  `scripts/check.sh` step.
- CI runs the BASE branch's `scripts/tier.py` (so a PR cannot change the rules by changing `tier.py`) before any PR
  code runs, and fails a PR whose body declares `Tier: LIGHT` while the changed files are HIGH. This is the job `tier`
  of its own workflow `.github/workflows/tier.yml`, which an edit of the PR text starts again; the long jobs of
  `ci.yml` do not start on an edit, and an edit never cancels a run of them. A PR can still change `tier.yml` and
  `ci.yml` themselves (a pull request runs the workflow files of its merge commit): the base copy of `tier.py` does not
  protect against that, a review of the workflow files does.

## Merge

- Squash merges only.
- Merge with `gh pr merge <n> --squash --match-head-commit <sha>`, where `<sha>` is the head the gates saw.
- Never use `gh pr merge --auto` on a HIGH PR; the reviewer must see the final head.
- Code-scanning alerts are read for the PR at `code-scanning/alerts?ref=refs/pull/<n>/head`, not `/merge` (it can
  return empty). A PR with an open alert there does not merge. Dependabot alerts exist only for `main`.
- For every PR that changes `uv.lock`, `pyproject.toml`, `Cargo.lock`, `Cargo.toml`, `deny.toml` or `.github/`, including Dependabot PRs, the review reads the
  dependency and lockfile diff.
