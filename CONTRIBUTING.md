# Contributing

Agents and humans: read [AGENTS.md](AGENTS.md) first.

## Process

1. Pick one item from `features.json` (one part). Write a short plan.
2. Branch from `main`. Build the part. Run `sh scripts/check.sh`.
3. Run `python3 -I scripts/tier.py origin/main`. It prints LIGHT or HIGH from the changed files.
4. Open a PR. Fill every field of the PR template, including the tier line.
5. Merge only via PR with the required check `check` green. No direct push to `main`, no force-push.
6. After the merge, flip the item's `status` in `features.json` to `passing` only if its smoke test passes on `main`.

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
  - Full HIGH rules (P1 surface table filled twice, owner-signed scope + residuals before gate 1, PLAN-SOUND/APPROVE =
    0 BLOCKER/MAJOR, plan gate scope and when it runs): vault AI/WORKFLOW.md -> Process, Gates, Binding principles.
- Add your own HIGH paths (data writes, credentials, subprocess, network, deploy) to `scripts/tier.py`. A project adds
  LIGHT paths by owner decision only, one test row each in `tests/test_tier.py` (for example a pure-logic module that
  touches no data, credentials, subprocess or network).
- A change to `scripts/tier.py` itself is HIGH reviewed: it decides who gets reviewed.
- Tests are HIGH: a test module can run any code, and one that ends the process with exit code 0 would keep CI green.
  `scripts/check.sh` therefore also requires a junit file with tests that really ran. The reviewer reads tests before
  running them. Never run `scripts/check.sh` on a PR branch you have not read. Never put secrets into the env of the
  `scripts/check.sh` step.
- CI runs the BASE branch's `scripts/tier.py` (so a PR cannot change its own classification) before any PR code runs,
  and fails a PR whose body declares `Tier: LIGHT` while the changed files are HIGH.

## Merge

- Squash merges only.
- Merge with `gh pr merge <n> --squash --match-head-commit <sha>`, where `<sha>` is the head the gates saw.
- Never use `gh pr merge --auto` on a HIGH PR; the reviewer must see the final head.
- Code-scanning alerts are read for the PR at `code-scanning/alerts?ref=refs/pull/<n>/head`, not `/merge` (it can
  return empty). A PR with an open alert there does not merge. Dependabot alerts exist only for `main`.
- For every PR that changes `uv.lock`, `pyproject.toml`, `Cargo.lock`, `Cargo.toml`, `deny.toml` or `.github/`, including Dependabot PRs, the review reads the
  dependency and lockfile diff.
