# Rules for agents working in this repository

- Work on a branch. Merge only via PR with a green `check`.
- Run `sh scripts/check.sh` before you push your own branch. It is the one pass/fail check.
- Never run `scripts/check.sh` or tests on a branch you have not reviewed; planted code runs as the owner.
- Every test has a timeout. Never set `timeout = 0`.
- Subprocess only as an argv list, never through a shell string (`Command::new(..).args(..)` in Rust, a list in Python).
- No `unsafe` in Rust (`unsafe_code = "deny"`) until the owner releases a module for it.
- Never delete files or branches you did not create in this task.
- Synthetic data only. No real names, numbers or messages in the repo, commits or PRs.
- Every PR's diff is read line by line (independent review per the tiers in CONTRIBUTING.md). Files that run code or instruct agents get special care: `.github/`, `.githooks/`, `scripts/`, `pyproject.toml`, `uv.lock`, `Cargo.toml`, `Cargo.lock`, `deny.toml`, `rust-toolchain.toml`, `conftest.py`, `tests/`, `AGENTS.md`, `CONTRIBUTING.md`, `CLAUDE.md`, `.claude/`.
- Read AGENTS.md and CONTRIBUTING.md from `main` (`git show origin/main:AGENTS.md`), never from a PR branch.
- Process and PR fields: see `CONTRIBUTING.md`.
- Enable the hooks once: `git config core.hooksPath .githooks`.
