"""L1: how much later the first prompt comes with `shld` than with plain `ssh`. Python 3.12+, standard library only.

    python3 lab/latency.py [--runs 20] [--host debian13] [--no-null]

The host is a container without a network (lab/hostlab.py); the way in is lab/delay_proxy.py in front of
`docker exec -i NAME sshd -i`, a line with a round trip time. Login to first prompt: from the start of the client in a
PTY to the moment the prompt is at the end of what it wrote. `ssh` and `shld` alternate (the order turns round every
second pair), `--runs` times each, after one run each that is not counted. The criterion is 40 ms round trip: the median
of `shld` at most 300 ms above the median of `ssh`. 80 ms is reported too, and 0 ms (the cost without a line).

Where the time goes: a second pass runs `shld` with a stand-in `ssh` first in PATH that writes down when each call of
the tool starts and ends (`-G`, the login `-fN`, the other calls, the session); the phases are medians per round trip
time, and from three round trip times follows how many round trips each phase costs (the slope). One login on the host
is traced with `strace -ttt -e execve`: the programs that the login starts and when.

Null controls: the delay of the proxy is real (`ssh` takes at least 100 ms longer at 80 ms than at 0 ms), and a stand-in
for `shld` that waits 400 ms first must fail the criterion. Exit 0 only if the criterion holds and both controls hold.
The CPU must be below 60 % busy: the lab waits for that before it starts (at most 10 minutes) and prints the value
before and after the measurement.
"""

from __future__ import annotations

import argparse
import fcntl
import os
import pty
import re
import select
import signal
import statistics
import struct
import subprocess
import sys
import termios
import time
from pathlib import Path

import hostlab
from hostlab import HOSTS, Container

WORK = hostlab.work_dir()
LIMIT = 0.300
CRITERION_RTT = 0.040
RTTS = (0.0, 0.040, 0.080)
PROMPTS = {"ssh": re.compile(rb"\$ $"), "shld": re.compile(rb"(?:\xe2\x9d\xaf|>)(?:\x1b\[0m)? $")}
ENV_BASE = {"TERM": "xterm-256color", "COLORTERM": "truecolor", "LANG": "C.UTF-8"}


def spawn(argv: list[str], env: dict[str, str]) -> tuple[int, int]:
    pid, fd = pty.fork()
    if pid == 0:
        try:
            fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
            os.execvpe(argv[0], argv, env)  # noqa: S606
        finally:
            os._exit(127)
    return pid, fd


def end_client(pid: int, fd: int) -> None:
    """Ask the client to end (`exit`), wait up to 10 s, then SIGKILL it by pid; reap it."""
    try:
        os.write(fd, b"exit\r")
    except OSError:
        pass
    end = time.monotonic() + 10
    while time.monotonic() < end:
        try:
            if select.select([fd], [], [], 0.1)[0] and not os.read(fd, 65536):
                break
        except OSError:
            break
    try:
        done, _ = os.waitpid(pid, os.WNOHANG)
        if done == 0:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
    except (ChildProcessError, ProcessLookupError):
        pass
    try:
        os.close(fd)
    except OSError:
        pass


def login_time(tool: str, argv: list[str], env: dict[str, str], limit: float = 30.0) -> tuple[float, float]:
    """(seconds from the start of the client to the first prompt, wall clock of the start)."""
    wall = time.time()
    t0 = time.monotonic()
    pid, fd = spawn(argv, env)
    buf = b""
    found = None
    try:
        while time.monotonic() - t0 < limit:
            if select.select([fd], [], [], 0.05)[0]:
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    break
                if not data:
                    break
                buf += data
                if PROMPTS[tool].search(buf):
                    found = time.monotonic() - t0
                    break
    finally:
        end_client(pid, fd)
    if found is None:
        raise RuntimeError(f"{tool}: no prompt within {limit} s; got {buf[-200:]!r}")
    return found, wall


def argv_for(tool: str, cfg: Path, binary: Path | None) -> list[str]:
    if tool == "shld":
        return [str(binary or hostlab.shld_binary()), "-F", str(cfg), "lab"]
    return ["ssh", "-F", str(cfg), "lab"]


def env_for(c: Container, path: str | None = None, **extra: str) -> dict[str, str]:
    return {"PATH": path or os.environ["PATH"], "HOME": str(c.dir), **ENV_BASE, **extra}


def cpu_busy() -> int:
    """Percent of the CPU that is busy: 100 minus idle, second sample of `top -l 2` (macOS; the first is not usable)."""
    out = subprocess.run(  # noqa: S603
        ["top", "-l", "2", "-n", "0", "-s", "2"],  # noqa: S607
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    ).stdout
    idle = re.findall(r"CPU usage:.*?([0-9.]+)% idle", out)
    return 100 - int(float(idle[-1])) if idle else 100


def wait_for_cpu(limit: int = 60, patience: float = 600.0) -> int:
    """Wait until the CPU is less than `limit` percent busy; the value then. Gives up after `patience` seconds."""
    end = time.monotonic() + patience
    busy = cpu_busy()
    while busy >= limit and time.monotonic() < end:
        time.sleep(10)
        busy = cpu_busy()
    return busy


def median(xs: list[float]) -> float:
    return statistics.median(xs)


def paired(c: Container, cfg: Path, runs: int, binary: Path | None = None) -> dict[str, list[float]]:
    """`runs` logins each, alternating; one run of each first, not counted."""
    env = env_for(c)
    for tool in ("ssh", "shld"):
        login_time(tool, argv_for(tool, cfg, binary), env)
    out: dict[str, list[float]] = {"ssh": [], "shld": []}
    for i in range(runs):
        order = ("ssh", "shld") if (i // 2) % 2 == 0 else ("shld", "ssh")
        for tool in order:
            out[tool].append(login_time(tool, argv_for(tool, cfg, binary), env)[0])
    return out


WRAPPER = """#!/bin/sh
now() {{ perl -MTime::HiRes=time -e 'printf "%.4f", time'; }}
a=$(now)
{ssh} "$@"
rc=$?
b=$(now)
echo "$a $b $rc $*" >> "$SHLD_TIMING_LOG"
exit $rc
"""


def kind_of(args: str) -> str:
    if " -G " in f" {args} " or args.startswith("-G "):
        return "-G"
    if "-fN" in args:
        return "login"
    if "-O " in args:
        return "-O"
    if "exec sh -c" in args:
        return "session"
    return "other"


def phases(c: Container, cfg: Path, runs: int, rtt: float, wrapper_dir: Path) -> dict[str, float]:
    """Medians of the phases of the login of `shld` (seconds): start, `-G` calls, login, session to prompt, rest."""
    rows: dict[str, list[float]] = {k: [] for k in ("start", "-G", "login", "-O", "session", "rest", "total")}
    for i in range(runs):
        log = wrapper_dir / f"timing-{rtt}-{i}.log"
        env = env_for(c, f"{wrapper_dir}:{os.environ['PATH']}", SHLD_TIMING_LOG=str(log))
        total, wall = login_time("shld", argv_for("shld", cfg, None), env)
        calls = [line.split(None, 3) for line in log.read_text().splitlines()]
        events = [(float(a), float(b), kind_of(rest)) for a, b, _rc, rest in calls]
        got = {k: 0.0 for k in rows}
        got["total"] = total
        got["start"] = min(e[0] for e in events) - wall
        for a, b, kind in events:
            if kind == "session":
                got["session"] = wall + total - a
            else:
                got[kind if kind in got else "rest"] += b - a
        known = got["start"] + got["-G"] + got["login"] + got["-O"] + got["session"]
        got["rest"] = max(0.0, total - known)
        for k, v in got.items():
            rows[k].append(v)
    return {k: median(v) for k, v in rows.items() if v}


def timeline(c: Container, rtt_cfg_tool: str = "shld") -> list[str]:
    """The programs that one login of `shld` starts on the host, with the time of each since the first (ms)."""
    log = f"/tmp/exec-timeline-{time.monotonic_ns()}.log"  # noqa: S108  # in the host
    cfg = c.config("lab", name="config-timeline", trace=log)
    login_time(rtt_cfg_tool, argv_for(rtt_cfg_tool, cfg, None), env_for(c))
    time.sleep(0.5)
    lines = c.sh(f"cat {log}").splitlines()
    out: list[str] = []
    t0 = None
    for line in lines:
        found = re.match(r'\d+\s+([0-9.]+)\s+execve\("([^"]+)", \[(.*?)\]', line)
        if not found:
            continue
        t = float(found[1])
        if t0 is None and "sshd" not in found[2]:
            t0 = t
        if t0 is not None:
            out.append(f"{(t - t0) * 1000:8.1f} ms  {found[2]}  {found[3][:70]}")
    return out


def report(tag: str, data: dict[str, list[float]]) -> float:
    a, b = median(data["ssh"]), median(data["shld"])
    print(
        f"  {tag}: ssh median {a * 1000:6.0f} ms (min {min(data['ssh']) * 1000:.0f}, "
        f"max {max(data['ssh']) * 1000:.0f}), "
        f"shld median {b * 1000:6.0f} ms (min {min(data['shld']) * 1000:.0f}, max {max(data['shld']) * 1000:.0f}), "
        f"excess {1000 * (b - a):+.0f} ms",
        flush=True,
    )
    return b - a


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="latency.py")
    ap.add_argument("--runs", type=int, default=20)
    ap.add_argument("--host", default="debian13")
    ap.add_argument("--no-null", action="store_true")
    ap.add_argument("--phase-runs", type=int, default=10)
    args = ap.parse_args(argv)
    hostlab.exit_on_signals()
    spec = HOSTS[args.host]
    if not hostlab.image_exists(spec):
        print(f"latency.py: no image {spec.image}; run lab/hosts.py --build", file=sys.stderr)
        return 2
    code = 0
    busy_before = wait_for_cpu()
    print(f"CPU busy before the measurement: {busy_before} % (limit 60)", flush=True)
    code |= 1 if busy_before >= 60 else 0
    stamp = time.strftime("%Y%m%d-%H%M%S")
    wrapper_dir = WORK / f"latency-{stamp}"
    wrapper_dir.mkdir(parents=True)
    with Container(spec, WORK) as c:
        results: dict[float, dict[str, list[float]]] = {}
        print(f"login to first prompt, {args.runs} runs each, host {spec.name}, client on this machine")
        for rtt in RTTS:
            cfg = c.config("lab", name=f"config-{rtt}", delay=rtt)
            results[rtt] = paired(c, cfg, args.runs)
            excess = report(f"{rtt * 1000:3.0f} ms round trip", results[rtt])
            if rtt == CRITERION_RTT:
                ok = excess <= LIMIT
                print(
                    f"  criterion (40 ms): excess {excess * 1000:+.0f} ms, limit {LIMIT * 1000:.0f} ms: "
                    f"{'ok' if ok else 'RED'}"
                )
                code |= 0 if ok else 1
        # control: the delay is real
        grown = median(results[0.080]["ssh"]) - median(results[0.0]["ssh"])
        print(
            f"  control: ssh takes {grown * 1000:.0f} ms longer at 80 ms than at 0 ms (needs 100): "
            f"{'ok' if grown >= 0.100 else 'FAIL'}"
        )
        code |= 0 if grown >= 0.100 else 1
        if not args.no_null:
            slow = wrapper_dir / "slow-shld"
            slow.write_text(f'#!/bin/sh\nsleep 0.4\nexec "{hostlab.shld_binary()}" "$@"\n')
            slow.chmod(0o755)
            cfg = c.config("lab", name="config-null", delay=CRITERION_RTT)
            data = paired(c, cfg, max(6, args.runs // 2), binary=slow)
            excess = report("null control, 400 ms added", data)
            ok = excess > LIMIT
            print(f"  control: a stand-in that adds 400 ms is red: {'ok' if ok else 'FAIL (it passed)'}")
            code |= 0 if ok else 1
        # where the time goes
        wrapper = wrapper_dir / "ssh"
        wrapper.write_text(
            WRAPPER.format(
                ssh=subprocess.run(["which", "ssh"], capture_output=True, text=True, check=False).stdout.strip()
            )
        )  # noqa: S603, S607
        wrapper.chmod(0o755)
        print(f"where the time goes in the login of shld (medians of {args.phase_runs} runs, ms)")
        print(f"  {'rtt':>6} {'start':>7} {'-G':>7} {'login':>7} {'-O':>7} {'session':>8} {'rest':>7} {'total':>7}")
        table: dict[float, dict[str, float]] = {}
        for rtt in RTTS:
            cfg = c.config("lab", name=f"config-ph-{rtt}", delay=rtt)
            table[rtt] = phases(c, cfg, args.phase_runs, rtt, wrapper_dir)
            p = table[rtt]
            print(
                f"  {rtt * 1000:6.0f} "
                + " ".join(
                    f"{p[k] * 1000:{w}.0f}"
                    for k, w in (
                        ("start", 7),
                        ("-G", 7),
                        ("login", 7),
                        ("-O", 7),
                        ("session", 8),
                        ("rest", 7),
                        ("total", 7),
                    )
                )
            )
        for k in ("login", "session", "total"):
            slope = (table[0.080][k] - table[0.0][k]) / 0.080
            print(f"  round trips in {k}: {slope:.1f} (slope of the median over the round trip time)")
        busy_after = cpu_busy()
        print(f"CPU busy after the measurement: {busy_after} %")
        print("the programs that one login of shld starts on the host (strace -ttt -e execve, round trip 0):")
        for line in timeline(c):
            print("  " + line)
    print("latency.py:", "all right" if code == 0 else "RED")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
