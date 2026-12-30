# sshield

## Commands

- Check (the one pass/fail command, CI runs the same): `sh scripts/check.sh`
- Test only: `cargo test --locked` (Rust) and `uv run pytest` (Python; needs the built `target/debug/shld`)
- Run: `cargo run -- --version`
- Tier of my change (LIGHT or HIGH): `python3 -I scripts/tier.py origin/main`
- Fast check (cargo fmt + ruff format/lint, used by the Stop hook): `sh scripts/fast-check.sh`

Done = `sh scripts/check.sh` prints `check.sh: OK` and the smoke test through the entry point passes.

## Facts that are not in the code

- Rust crate `sshield` (binary `shld`) lives in `src/`. Python (`scripts/`, `tests/`, later `lab/`) is tooling only;
  `pyproject.toml` has no build system.
- `unsafe_code = "deny"` in `Cargo.toml` until part T1 releases the `pty` module.
- `features.json` is the feature list. All items start `failing`; flip one to `passing` only when its smoke test
  passes on `main`. `smoke_test` may be `null` only while `failing`. Never delete or reword an item to make it pass.
- `scripts/tier.py` decides LIGHT or HIGH from file paths. Default is HIGH. Add this project's HIGH paths there.
- The Stop hook (`.claude/settings.json`) runs `scripts/fast-check.sh`; exit 2 means fix format/lint first.
- Every test runs under a timeout (pytest: 30 s in `pyproject.toml`). Never raise it to 0.
- Never run tests or scripts from a branch you have not reviewed.

## More

Rules and process: `AGENTS.md`, `CONTRIBUTING.md`. Standing rules: the vault `AI/WORKFLOW.md` (single source of truth).
