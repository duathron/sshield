"""What the record costs at the login: the time from the start of `shld` to its first prompt, for a build with the
record (`--head`) against a build from before it (`--base`, for example `main`). Python 3.12+, standard library only.

    python3 lab/logincost.py --base PATH_TO_SHLD_OF_MAIN [--head PATH] [--server loopback|inetd] [--runs 20]
                             [--limit-ms 300] [--trial] [--no-null]

One lab `sshd` (`loopback` on macOS, `inetd` in the container; lab/server.py). Each login is a client in a PTY that
runs until the prompt of the tool is at the end of what it wrote; then `exit`. The two builds alternate (the order turns
round every second pair), `--runs` times each, after one run each that is not counted. Every client has a home of its
own, the record of the head goes there (`XDG_DATA_HOME`), as it does for a user. The criterion: the median of the head
at most `--limit-ms` above the median of the base (the limit of lab/latency.py, L1).

Null controls (each must come out as it should, or the run is not a measurement):
  brake   the head behind a stand-in that waits 500 ms more than the limit before it starts `shld`: the excess must
          be above the limit (red)
  same    the head against itself: the excess must stay below the limit (the noise of this machine)

The machine must be quiet: on macOS the CPU must be below 60 % busy (waited for, 10 minutes at most). A machine that
stays busy gives a run that is not a measurement: the script says so and exits 1. `--trial` skips that wait and marks
every line TRIAL; its exit code holds the controls only, not the criterion. Use it for short runs (`--runs 3`).
"""

from __future__ import annotations

import argparse
import os
import re
import select
import shlex
import statistics
import sys
import time
from pathlib import Path

import cases
import throughput
from server import HOST, lab

LIMIT_MS = 300
BRAKE_MARGIN_MS = 500  # the brake waits the limit plus this: the noise of a busy machine does not hide it
PROMPT = throughput.READY["shld"]
LOGIN_SECONDS = 30.0


def median(xs: list[float]) -> float:
    return statistics.median(xs)


def excess_ms(times: dict[str, list[float]]) -> float:
    """Milliseconds that the median of the head is above the median of the base (negative: below)."""
    return 1000 * (median(times["head"]) - median(times["base"]))


def order(i: int) -> tuple[str, str]:
    """Which build goes first in pair `i`: the order turns round every second pair."""
    return ("base", "head") if (i // 2) % 2 == 0 else ("head", "base")


def brake(directory: Path, binary: Path, seconds: float) -> Path:
    """A stand-in for `binary` that waits `seconds` and then runs it with the same arguments."""
    script = directory / f"brake-{binary.name}"
    script.write_text(f'#!/bin/sh\nsleep {seconds}\nexec {shlex.quote(str(binary))} "$@"\n')
    script.chmod(0o755)
    return script


def client(binary: Path, lb, home: Path) -> tuple[list[str], dict[str, str]]:
    """The build `binary` against the lab sshd, with a home of its own and the record inside it."""
    home.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "XDG_DATA_HOME": str(home / "data"),
        "TERM": "xterm-256color",
        "LANG": "en_US.UTF-8" if sys.platform == "darwin" else "C.UTF-8",
    }
    return [str(binary), "-F", str(lb.config), HOST], env


def login(argv: list[str], env: dict[str, str], ready: re.Pattern[bytes] = PROMPT) -> float:
    """Seconds from the start of the client to the first prompt; then `exit` and the end of the client."""
    t0 = time.monotonic()
    pid, fd = throughput.spawn(argv, env)
    done = False
    try:
        seen = b""
        while not ready.search(seen[-64:]):
            if time.monotonic() - t0 >= LOGIN_SECONDS:
                raise RuntimeError(f"no prompt within {LOGIN_SECONDS:.0f} s; got {seen[-200:]!r}")
            if select.select([fd], [], [], 0.05)[0]:
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    data = b""
                if not data:
                    raise RuntimeError(f"the client ended before the prompt; got {seen[-200:]!r}")
                seen += data
        found = time.monotonic() - t0
        os.write(fd, b"exit\r")
        end = time.monotonic() + 15
        while True:
            left = end - time.monotonic()
            if left <= 0:
                throughput.kill_group(pid)
                break
            try:
                if select.select([fd], [], [], min(left, 0.2))[0] and not os.read(fd, 65536):
                    break
            except OSError:
                break
        os.wait4(pid, 0)
        done = True
        return found
    finally:
        if not done:
            throughput.kill_group(pid)
            try:
                os.wait4(pid, 0)
            except ChildProcessError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


def paired(clients: dict[str, tuple[list[str], dict[str, str]]], runs: int) -> dict[str, list[float]]:
    """`runs` logins each of `base` and `head`, alternating; one of each first, not counted."""
    for name in ("base", "head"):
        login(*clients[name])
    out: dict[str, list[float]] = {"base": [], "head": []}
    for i in range(runs):
        for name in order(i):
            out[name].append(login(*clients[name]))
    return out


def show(tag: str, times: dict[str, list[float]]) -> float:
    excess = excess_ms(times)
    print(
        f"  {tag}: base median {median(times['base']) * 1000:.0f} ms "
        f"(min {min(times['base']) * 1000:.0f}, max {max(times['base']) * 1000:.0f}), "
        f"head median {median(times['head']) * 1000:.0f} ms "
        f"(min {min(times['head']) * 1000:.0f}, max {max(times['head']) * 1000:.0f}), excess {excess:+.0f} ms",
        flush=True,
    )
    return excess


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="logincost.py")
    ap.add_argument("--base", type=Path, required=True, help="the `shld` from before the record (for example main)")
    ap.add_argument("--head", type=Path, default=None, help="the `shld` with the record (default: SHLD_BIN or debug)")
    ap.add_argument("--server", choices=("loopback", "inetd"), default="loopback")
    ap.add_argument("--runs", type=int, default=20)
    ap.add_argument("--limit-ms", type=int, default=LIMIT_MS)
    ap.add_argument("--trial", action="store_true", help="no wait for a quiet machine, criterion not in the exit code")
    ap.add_argument("--no-null", action="store_true")
    args = ap.parse_args(argv)
    head = args.head or cases.shld_binary()
    for name, path in (("--base", args.base), ("--head", head)):
        if not path.is_file():
            print(f"logincost.py: {name} {path} is not a file", file=sys.stderr)
            return 2
    if args.runs < 1:
        print("logincost.py: --runs must be at least 1", file=sys.stderr)
        return 2
    tag = "TRIAL " if args.trial else ""
    busy, quiet = throughput.cpu_wait(args.trial)
    if busy is not None:
        print(f"CPU busy before the measurement: {busy} % (limit {throughput.CPU_LIMIT})", flush=True)
    if not quiet:
        print("logincost.py: the machine is not quiet: this is not a measurement, no run made", file=sys.stderr)
        return 1
    criterion = 0
    controls = 0
    with lab(args.server, sshd_options=cases.TARGETS["shld"].sshd_options) as lb:
        home = lb.dir / "home"
        print(f"login to first prompt, {args.runs} runs each, base {args.base.name}, head {head.name}")
        times = paired(
            {"base": client(args.base, lb, home / "base"), "head": client(head, lb, home / "head")}, args.runs
        )
        excess = show(f"{tag}head against base", times)
        ok = excess <= args.limit_ms
        print(f"  {tag}criterion: excess {excess:+.0f} ms, limit {args.limit_ms} ms: {'ok' if ok else 'RED'}")
        criterion |= 0 if ok else 1
        if not args.no_null:
            wait = (args.limit_ms + BRAKE_MARGIN_MS) / 1000
            slow = brake(lb.dir, head, wait)
            runs = max(2, args.runs // 2)
            data = paired({"base": client(head, lb, home / "same-a"), "head": client(slow, lb, home / "brake")}, runs)
            braked = show(f"control, head behind a brake of {wait * 1000:.0f} ms, against head", data)
            red = braked > args.limit_ms
            print(f"  control: a stand-in that adds {wait * 1000:.0f} ms is red: {'ok' if red else 'FAIL (it passed)'}")
            controls |= 0 if red else 1
            data = paired({"base": client(head, lb, home / "same-b"), "head": client(head, lb, home / "same-c")}, runs)
            noise = show("control, head against itself", data)
            calm = abs(noise) < args.limit_ms
            print(f"  control: the same build against itself stays within the limit: {'ok' if calm else 'FAIL'}")
            controls |= 0 if calm else 1
    if busy is not None:
        import latency

        print(f"CPU busy after the measurement: {latency.cpu_busy()} %")
    code = controls | (0 if args.trial else criterion)
    print("logincost.py:", "trial, criterion not judged" if args.trial else "all right" if code == 0 else "RED")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
