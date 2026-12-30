#!/bin/sh
# Fast check (cargo fmt + ruff format/lint only, no tests). Full check: scripts/check.sh.
#
# Usage:
#   sh scripts/fast-check.sh          Claude Code Stop hook (.claude/settings.json). Fail-open.
#   sh scripts/fast-check.sh --git    git pre-commit hook (.githooks/pre-commit). Fail-closed.
#
# Exit codes:
#   0  clean. Stop mode only: also when cargo fmt or ruff is unavailable (then a JSON systemMessage on
#      stdout shows a visible warning to the user; plain stderr on exit 0 is not shown by Claude Code).
#   1  --git mode only: cargo fmt or ruff is unavailable (run: uv sync).
#   2  format or lint failed; the tool output is on stderr. For a Stop hook, exit 2 blocks the stop
#      and feeds stderr back to Claude.
#
# Ruff comes from `uv run --frozen ruff`, i.e. the version pinned in uv.lock. A ruff from PATH is
# never used: it may differ from the lock and disagree with CI.
#
# Loop guard (Stop mode): Claude Code sends JSON on stdin with "stop_hook_active": true when Claude
# is already continuing because of a Stop hook. Then exit 0, or Claude can never stop on an error
# it cannot fix.
set -u

mode=stop
[ "${1:-}" = "--git" ] && mode=git

if [ "$mode" = stop ]; then
    if [ ! -t 0 ]; then
        input=$(cat 2>/dev/null || true)
        case $input in
        *'"stop_hook_active":true'* | *'"stop_hook_active": true'*) exit 0 ;;
        esac
    fi
    root=${CLAUDE_PROJECT_DIR:-.}
else
    # Worktree-safe: the top of the tree this hook runs in, not an env var.
    root=$(git rev-parse --show-toplevel) || {
        echo "fast-check.sh: not inside a git work tree" >&2
        exit 1
    }
fi
cd "$root" || exit 1

if ! cargo fmt --version >/dev/null 2>&1; then
    if [ "$mode" = git ]; then
        echo "fast-check.sh: cargo fmt not available (install rustup and the pinned toolchain); commit refused" >&2
        exit 1
    fi
    printf '%s\n' '{"systemMessage": "fast-check.sh: cargo fmt not available; Rust format check skipped"}'
    exit 0
fi

if ! uv run --frozen ruff --version >/dev/null 2>&1; then
    if [ "$mode" = git ]; then
        echo "fast-check.sh: ruff not available via 'uv run --frozen ruff' (run: uv sync); commit refused" >&2
        exit 1
    fi
    printf '%s\n' '{"systemMessage": "fast-check.sh: ruff not available (run: uv sync); format/lint check skipped"}'
    exit 0
fi

out=$(cargo fmt --check 2>&1) || {
    printf '%s\n' "fast-check.sh: cargo fmt --check failed (fix: cargo fmt)" "$out" >&2
    exit 2
}
# Python tooling covers scripts/, tests/ and lab/ (lab/ may not exist yet).
pydirs="scripts tests"
[ -d lab ] && pydirs="$pydirs lab"
# shellcheck disable=SC2086  # $pydirs is a fixed, space-separated list of directory names
out=$(uv run --frozen ruff format --check $pydirs 2>&1) || {
    printf '%s\n' "fast-check.sh: ruff format --check failed (fix: uv run ruff format $pydirs)" "$out" >&2
    exit 2
}
# shellcheck disable=SC2086
out=$(uv run --frozen ruff check $pydirs 2>&1) || {
    printf '%s\n' "fast-check.sh: ruff check failed" "$out" >&2
    exit 2
}
exit 0
