"""L2: how much later 200 MB of output arrive through `shld` than through plain `ssh`, and how much memory `shld` needs.
Python 3.12+, standard library only.

    python3 lab/throughput.py [--server loopback|inetd] [--mb 200] [--runs 5] [--limit 1.4] [--memory-limit 200]
                              [--trial] [--no-null]

One lab `sshd` (`loopback` on macOS, `inetd` in the container; lab/server.py). The driver starts the client in a PTY,
waits for the prompt, types `yes LINE | head -c N; echo DONE-$((6*7))` and reads the screen as fast as it comes: it
counts the bytes and looks at the last 2 KB only, for the end mark (the typed line holds `$((6*7))`, not the mark).
The time is from the Enter to the end mark. `ssh` and `shld` alternate (the order turns round every second pair),
`--runs` times each, after one run each that is not counted. The criterion: the median of `shld` at most `--limit` times
the median of `ssh`. The record of `shld` goes to the lab directory (`XDG_DATA_HOME`), as it does for a user.

Memory: the peak resident size that the kernel reports for the client and what it waited for (`wait4`, `ru_maxrss`: the
tool and the `ssh` below it, so the value is an upper bound for the tool), in one run of its own that is not timed.
Criterion: below `--memory-limit` MB.

Null controls (each must be red, or the run is):
  brake   `shld` read through a brake that lets at most a quarter of the speed of the slower of `ssh` and `shld`
          through: the criterion must fail, and the braked `shld` must be slower than the unbraked one by more than
          the limit (a `shld` that is slow of itself does not pass for a brake)
  meter   the memory meter is shown a stand-in that holds 250 MB: it must read at least 250 MB
  bytes   a stand-in that sends 10 bytes less than asked for: the byte count must say so

The machine must be quiet: on macOS the CPU must be below 60 % busy (waited for, 10 minutes at most). A machine that
stays busy gives a run that is not a measurement: the script says so and exits 1. `--trial` skips that wait and marks
every line TRIAL; its exit code holds the controls only, not the criteria. Use it for short runs (`--mb 5 --runs 2`).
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
from dataclasses import dataclass
from pathlib import Path

import cases
from server import HOST, lab

# 1.4 and not 1.25: a minimal relay with a second terminal and nothing of `shld` in it already takes 1.19 to 1.29 times
# as long as `ssh` on macOS, so 1.25 cannot be held there.
LIMIT = 1.4
MEMORY_LIMIT_MB = 200
MB = 1_000_000
LINE = "0123456789abcdefghijklmnopqrstuvwxyz" * 2 + "0123456789"  # 82 characters: a line of ordinary output
END_MARK = b"DONE-42"
TAIL = 2048  # bytes of the output that the driver looks at: the mark and the prompt of the tool that follows it
CPU_LIMIT = 60
RUN_SECONDS = 120.0
READY = {
    "ssh": re.compile(rb"remote-bash# $"),
    "shld": re.compile(rb"(?:\xe2\x9d\xaf|>)(?:\x1b\[0m)? $"),
}


@dataclass
class Run:
    seconds: float
    received: int
    peak_kb: int  # ru_maxrss in KiB, 0 if not asked for


def command_line(nbytes: int) -> bytes:
    """What is typed at the prompt: `nbytes` of lines, then the end mark. The mark is computed by the shell."""
    return f"yes {LINE} | head -c {nbytes}; echo DONE-$((6*7))\r".encode()


def ends_with_mark(tail: bytes) -> bool:
    return END_MARK in tail


def spawn(argv: list[str], env: dict[str, str]) -> tuple[int, int]:
    """The client in a PTY of 30 rows and 100 columns, with the signals as a terminal program gets them."""
    pid, fd = pty.fork()
    if pid == 0:
        try:
            for name in ("SIGPIPE", "SIGINT", "SIGQUIT", "SIGTERM", "SIGHUP"):
                signal.signal(getattr(signal, name), signal.SIG_DFL)
            signal.pthread_sigmask(signal.SIG_SETMASK, set())
            fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
            os.execvpe(argv[0], argv, env)  # noqa: S606
        finally:
            os._exit(127)
    return pid, fd


def kill_group(pid: int) -> None:
    """The client is the leader of its own session (`pty.fork`): SIGKILL for the group ends it and what it started."""
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def read_until(fd: int, matched, limit: float, cap: float = 0.0) -> tuple[int, float]:
    """Read from `fd` as fast as it comes until `matched(last bytes)`; (number of bytes, time of the match). `cap`:
    bytes per second the reader lets through at most (the brake of the null control), 0 for none. The data is not
    looked at: only its count and its last TAIL bytes."""
    began = time.monotonic()
    end = began + limit
    total = 0
    tail = b""
    while True:
        left = end - time.monotonic()
        if left <= 0:
            raise RuntimeError(f"the end mark did not come in {limit:.0f} s ({total} bytes read)")
        if not select.select([fd], [], [], min(left, 1.0))[0]:
            continue
        try:
            data = os.read(fd, 1 << 18)
        except OSError as exc:
            raise RuntimeError(f"the client ended before the end mark ({total} bytes read)") from exc
        if not data:
            raise RuntimeError(f"the client ended before the end mark ({total} bytes read)")
        total += len(data)
        tail = data[-TAIL:] if len(data) >= TAIL else (tail + data)[-TAIL:]
        if matched(tail):
            return total, time.perf_counter()
        if cap and (ahead := total / cap - (time.monotonic() - began)) > 0:
            time.sleep(ahead)  # the speed since the start, not per read: a sleep that runs long is made up for


def drive(argv: list[str], env: dict[str, str], ready: re.Pattern[bytes], nbytes: int, cap: float = 0.0) -> Run:
    """One run: start, wait for the prompt, type the command, read to the end mark, type `exit`, wait for the end."""
    pid, fd = spawn(argv, env)
    done = False
    try:
        end = time.monotonic() + 30
        head = b""
        while not ready.search(head[-64:]):
            if time.monotonic() >= end:
                raise RuntimeError(f"no prompt within 30 s; got {head[-200:]!r}")
            if select.select([fd], [], [], 0.2)[0]:
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    data = b""
                if not data:
                    raise RuntimeError(f"the client ended before the prompt; got {head[-200:]!r}")
                head += data
        started = time.perf_counter()
        os.write(fd, command_line(nbytes))
        received, stopped = read_until(fd, ends_with_mark, RUN_SECONDS, cap)
        os.write(fd, b"exit\r")
        end = time.monotonic() + 15
        while True:  # the rest of the output, up to the end of the client
            left = end - time.monotonic()
            if left <= 0:
                kill_group(pid)
                break
            try:
                if select.select([fd], [], [], min(left, 0.2))[0] and not os.read(fd, 65536):
                    break
            except OSError:
                break
        _, _status, usage = os.wait4(pid, 0)
        done = True
        peak = usage.ru_maxrss // 1024 if sys.platform == "darwin" else usage.ru_maxrss  # bytes on macOS, KiB on Linux
        return Run(stopped - started, received, peak)
    finally:
        if not done:
            kill_group(pid)
            try:
                os.wait4(pid, 0)
            except ChildProcessError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


def median(xs: list[float]) -> float:
    return statistics.median(xs)


def order(i: int) -> tuple[str, str]:
    """Which client goes first in pair `i`: the order turns round every second pair."""
    return ("ssh", "shld") if (i // 2) % 2 == 0 else ("shld", "ssh")


def ratio_of(times: dict[str, list[float]]) -> float:
    return median(times["shld"]) / median(times["ssh"])


def cpu_wait(trial: bool) -> tuple[int | None, bool]:
    """(percent busy, quiet enough). Only on macOS, where `top` says it (lab/latency.py); elsewhere not asked."""
    if trial or sys.platform != "darwin":
        return None, True
    import latency

    busy = latency.wait_for_cpu(CPU_LIMIT)
    return busy, busy < CPU_LIMIT


def argv_env(tool: str, lb, home: Path) -> tuple[list[str], dict[str, str]]:
    """The client of `tool` against the lab sshd, and its environment: a home of its own, the record inside it."""
    home.mkdir(exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "XDG_DATA_HOME": str(home / "data"),
        "TERM": "xterm-256color",
        "LANG": "en_US.UTF-8" if sys.platform == "darwin" else "C.UTF-8",
    }
    if tool == "shld":
        return [str(cases.shld_binary()), "-F", str(lb.config), HOST], env
    return ["ssh", "-F", str(lb.config), "-t", HOST, cases.REMOTE_COMMAND], env


def stand_in(script: str) -> tuple[list[str], dict[str, str]]:
    """A client for the controls: a Python program that plays the host's shell (prompt, one command, `exit`)."""
    return [sys.executable, "-c", script], {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "TERM": "xterm"}


# The stand-ins speak the protocol of the driver: a prompt, a line, the bytes, the mark, and `exit`. `{extra}` is a line
# of Python that runs before the bytes (memory), `{short}` the number of bytes that are left out.
STAND_IN = r"""
import os, re, sys
sys.stdout.write("remote-bash# "); sys.stdout.flush()
line = sys.stdin.readline()
n = int(re.search(r"head -c (\d+)", line).group(1)) - {short}
{extra}
out = sys.stdout.buffer
sent = 0
chunk = b"x" * 1023 + b"\n"
while sent < n:
    part = chunk[: n - sent]
    out.write(part); sent += len(part)
out.write(b"\nDONE-" + str(6 * 7).encode() + b"\r\n"); out.flush()
sys.stdin.readline()
"""


def control_meter(held_mb: int = 250, really_held_mb: int | None = None) -> tuple[bool, str]:
    """The meter reads the peak of a stand-in that holds `held_mb` MB: at least that much, and a plain one reads less.
    `really_held_mb` is for the test of this control: a stand-in that holds less than it is said to must make it red."""
    held = really_held_mb or held_mb
    big = STAND_IN.format(short=0, extra=f"hold = bytearray(b'y' * ({held} * 1024 * 1024))")
    plain = STAND_IN.format(short=0, extra="")
    a = drive(*stand_in(big), READY["ssh"], 1000)
    b = drive(*stand_in(plain), READY["ssh"], 1000)
    ok = a.peak_kb >= held_mb * 1024 and b.peak_kb < 100 * 1024
    return ok, f"a stand-in with {held_mb} MB reads {a.peak_kb // 1024} MB, a plain one {b.peak_kb // 1024} MB"


def control_bytes(nbytes: int) -> tuple[bool, str]:
    """The byte count sees a stand-in that sends 10 bytes less than asked for."""
    short = drive(*stand_in(STAND_IN.format(short=10, extra="")), READY["ssh"], nbytes)
    whole = drive(*stand_in(STAND_IN.format(short=0, extra="")), READY["ssh"], nbytes)
    return (
        short.received < whole.received and whole.received >= nbytes,
        f"asked for {nbytes}: a full stand-in gave {whole.received}, a short one {short.received}",
    )


def profile_of(binary: Path) -> str:
    """`release` or `debug` from the path of the binary (`target/linux/shld` is the debug build of the container)."""
    parts = binary.parts
    if "release" in parts or binary.name.endswith("-release"):
        return "release"
    return "debug"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="throughput.py")
    ap.add_argument("--server", choices=("loopback", "inetd"), default="loopback")
    ap.add_argument("--mb", type=int, default=200)
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--limit", type=float, default=LIMIT)
    ap.add_argument("--memory-limit", type=int, default=MEMORY_LIMIT_MB)
    ap.add_argument("--trial", action="store_true", help="no wait for a quiet machine, criteria not in the exit code")
    ap.add_argument("--no-null", action="store_true")
    args = ap.parse_args(argv)
    if args.runs < 1 or args.mb < 1:
        print("throughput.py: --runs and --mb must be at least 1", file=sys.stderr)
        return 2
    # The speed of the tool is measured on the release build: a debug build is several times slower and says nothing
    # about what a user gets. `SHLD_BIN` names another binary (the container one); the profile is printed.
    if "SHLD_BIN" not in os.environ:
        root = Path(__file__).resolve().parent.parent
        built = subprocess.run(["cargo", "build", "--release", "--locked"], cwd=root, timeout=1200, check=False)  # noqa: S603, S607
        if built.returncode != 0:
            print("throughput.py: the release build failed", file=sys.stderr)
            return 2
        os.environ["SHLD_BIN"] = str(root / "target" / "release" / "shld")
    if not cases.shld_binary().is_file():
        print(f"throughput.py: {cases.shld_binary()} is not a file (build it, or set SHLD_BIN)", file=sys.stderr)
        return 2
    tag = "TRIAL " if args.trial else ""
    print(f"  binary: {cases.shld_binary()} (profile {profile_of(cases.shld_binary())})", flush=True)
    nbytes = args.mb * MB
    busy, quiet = cpu_wait(args.trial)
    if busy is not None:
        print(f"CPU busy before the measurement: {busy} % (limit {CPU_LIMIT})", flush=True)
    if not quiet:
        print("throughput.py: the machine is not quiet: this is not a measurement, no run made", file=sys.stderr)
        return 1
    criteria = 0
    controls = 0
    target = cases.TARGETS["shld"]
    with lab(args.server, sshd_options=target.sshd_options) as lb:
        home = lb.dir / "home"
        clients = {t: argv_env(t, lb, home) for t in ("ssh", "shld")}

        def go(tool: str, cap: float = 0.0) -> Run:
            return drive(*clients[tool], READY[tool], nbytes, cap)

        for tool in ("ssh", "shld"):
            go(tool)  # not counted
        times: dict[str, list[float]] = {"ssh": [], "shld": []}
        got: dict[str, int] = {"ssh": 0, "shld": 0}
        for i in range(args.runs):
            for tool in order(i):
                r = go(tool)
                times[tool].append(r.seconds)
                got[tool] = min(got[tool] or r.received, r.received)
        for tool in ("ssh", "shld"):
            print(
                f"  {tag}{tool}: median {median(times[tool]):.2f} s "
                f"(min {min(times[tool]):.2f}, max {max(times[tool]):.2f}) of {args.runs}, "
                f"{got[tool] / MB:.0f} MB received at the least",
                flush=True,
            )
        ratio = ratio_of(times)
        ok = ratio <= args.limit
        print(
            f"  {tag}criterion: shld takes {ratio:.2f} times as long as ssh, limit {args.limit}: "
            f"{'ok' if ok else 'RED'}"
        )
        criteria |= 0 if ok else 1
        whole = all(g >= nbytes for g in got.values())
        print(f"  {tag}every run received at least {nbytes / MB:.0f} MB: {'ok' if whole else 'RED'}")
        criteria |= 0 if whole else 1
        memory = go("shld")
        mem_mb = memory.peak_kb / 1024
        ok = mem_mb < args.memory_limit
        print(
            f"  {tag}memory: peak of shld and what it waited for {mem_mb:.0f} MB, limit {args.memory_limit}: "
            f"{'ok' if ok else 'RED'}"
        )
        criteria |= 0 if ok else 1
        if not args.no_null:
            cap = nbytes / max(median(times["ssh"]), median(times["shld"])) / 4
            braked = [go("shld", cap).seconds for _ in range(max(2, args.runs // 2))]
            slow = median(braked) / median(times["ssh"])
            own = median(braked) / median(times["shld"])
            red = slow > args.limit and own > args.limit
            print(
                f"  control: a brake that lets a quarter of the speed of the slower one through gives {slow:.2f} times "
                f"ssh and {own:.2f} times the unbraked shld: "
                f"{'ok, red as it must be' if red else 'FAIL (it passed)'}"
            )
            controls |= 0 if red else 1
            for name, (good, text) in (("meter", control_meter()), ("bytes", control_bytes(nbytes // 100 or 1))):
                print(f"  control {name}: {text}: {'ok' if good else 'FAIL'}")
                controls |= 0 if good else 1
    if busy is not None:
        import latency

        print(f"CPU busy after the measurement: {latency.cpu_busy()} %")
    code = controls | (0 if args.trial else criteria)
    print("throughput.py:", "trial, criteria not judged" if args.trial else "all right" if code == 0 else "RED")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
