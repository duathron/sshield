"""R1: what a session leaves on the host. Python 3.12+, standard library only; needs docker, tmux and the host images.

    python3 lab/residue.py [--hosts debian13,centos7] [--ends exit,tilde-dot,kill-client,cut,kill-remote] [--no-nulls]

Per host (Debian 13 and CentOS 7) and per end of the session, once with plain `ssh` and once with `shld`, the same
actions in a container of its own (no network):

  before    all files of all writable file systems (path, type, mode, owner, size, content hash) and all processes
  session   login, `cd /tmp`, `echo hello`, three seconds of quiet
  end       `exit`; `~.`; SIGKILL of the local client; the connection cut (the proxy is killed);
            SIGKILL of the remote shell
  after     the same snapshot, taken when the processes of the host have settled

While the session runs a loop in the container lists /tmp, /var/tmp, /dev/shm, /run and the home folders over and over:
a path that is there at any moment and was not there before is a path of the session, even if it is gone at the end
(here-documents and process substitution of an old bash make temporary files).

What is compared is `shld` against `ssh`, by the kind of change: a file that is created, removed or changed (type, mode,
owner, size, content; for directories not the size) counts as equal when plain `ssh` has the same kind of change at the
same path (login records, `~/.bash_history`); the content of such a file is not compared, it holds times and commands.
Processes are compared as the lists of (user, command line with the digits made N) left over or gone. Exit 0 only if
there is no difference at all, for every end, and every null control is red where it must be.

Null controls: a copy of the tree is built in the scratch folder with one change in the rc (it is inside the binary):
`file` makes a file in /tmp, `process` leaves a background process, `transient` makes a file and takes it away two
seconds later. The first must show in the files, the second in the processes, the third only in the loop.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

import hostlab
import hosts
import screens
from hostlab import HOSTS, MODES, Container

R1_HOSTS = ("debian13", "centos7")
ENDS = ("exit", "tilde-dot", "kill-client", "cut", "kill-remote")
WORK = hosts.WORK
PARALLEL = 4
LATE = 75  # seconds more that a leftover on the host is waited for
WATCH = "/tmp /var/tmp /dev/shm /run /var/run /home /root"  # noqa: S108  # the folders of the host that the loop lists
SNAP = "SNAP-9f3c1"
NULLS = {
    "file": (": > /tmp/shld-null-file\n", "files"),
    "process": ("( setsid sleep 3000 </dev/null >/dev/null 2>&1 & )\n", "processes"),
    "transient": (
        ": > /tmp/shld-null-tmp\n( sleep 2; rm -f /tmp/shld-null-tmp ) </dev/null >/dev/null 2>&1 &\n",
        "loop",
    ),
}

FILES_SCRIPT = (
    f"# {SNAP}\n"
    "for m in $(awk '$3 !~ /^(proc|sysfs|cgroup2?|devpts|mqueue|securityfs|debugfs|tracefs|binfmt_misc|fusectl|configfs"
    "|pstore|bpf)$/ && $2 !~ /^\\/(proc|sys)(\\/|$)/ { print $2 }' /proc/self/mounts | sort -u); do\n"
    "  find \"$m\" -xdev -printf 'F\\t%p\\t%y\\t%m\\t%U:%G\\t%s\\n' 2>/dev/null\n"
    "  find \"$m\" -xdev -type f -exec sha256sum {} + 2>/dev/null | sed 's/^/H\\t/'\n"
    "done\n"
)
PROCS_SCRIPT = f"# {SNAP}\nps -e -o pid= -o ppid= -o user= -o tty= -o args="
LOOP_SCRIPT = f"# SAMPLER-{{n}}\nwhile :; do find {WATCH} -xdev -printf 'S %p\\n' 2>/dev/null; echo '==SAMPLE'; done"

Record = tuple[str, str, str, str, str]  # type, mode, owner, size, hash

# What a mode is meant to do differently from plain `ssh` on the host: per mode and end, per area, patterns of the
# entries of the comparison (digits made N in the processes). Each pattern must match at least one entry, else the
# run is red; an entry that matches one is named in the output and not counted as a difference. `--tmux`: the
# session and its server stay on the host when the connection ends (all ends but `exit`, which ends the shell of
# tmux, and `kill-remote`, which kills it); the directory of the socket stays in every end.
_TMUX_SOCKET = {
    "files": (
        r"^/tmp/tmux-\d+: ssh no change, shld created d$",
        r"^/tmp/tmux-\d+/default: ssh no change, shld created s$",
    ),
    "loop": (r"^/tmp/tmux-\d+(/default(\.lock)?)?$",),
}
_TMUX_STAYS = {
    "files": (*_TMUX_SOCKET["files"], r"^/home/lab/\.bash_history: ssh created f, shld no change$"),
    "processes": (
        r"^left lab tmux new-session -A -s lab: ssh no, shld yes$",
        r"^left lab -bash: ssh no, shld yes$",
    ),
    "loop": _TMUX_SOCKET["loop"],
}
# `--no-history`: plain `ssh` creates `~/.bash_history` when the shell ends, the shell of the tool does not (the
# account of the lab has none before; the promise is that nothing of the host's history is written or touched).
_NO_HISTORY = {"files": (r"^/home/lab/\.bash_history: ssh created f, shld no change$",)}
EXPECTED: dict[str, dict[str, dict[str, tuple[str, ...]]]] = {
    "no-history": {"exit": _NO_HISTORY, "tilde-dot": _NO_HISTORY, "kill-client": _NO_HISTORY, "cut": _NO_HISTORY},
    "tmux": {
        "exit": _TMUX_SOCKET,
        "kill-remote": _TMUX_SOCKET,
        "tilde-dot": _TMUX_STAYS,
        "kill-client": _TMUX_STAYS,
        "cut": _TMUX_STAYS,
    },
}


# --- snapshots ------------------------------------------------------------------------------------------------


def snapshot_files(c: Container) -> dict[str, Record]:
    done = c.exec(["sh", "-c", FILES_SCRIPT], timeout=300)
    meta: dict[str, tuple[str, str, str, str]] = {}
    hashes: dict[str, str] = {}
    for line in done.stdout.decode(errors="replace").splitlines():
        kind, _, rest = line.partition("\t")
        if kind == "F":
            path, kind_, mode, owner, size = rest.split("\t")
            meta[path] = (kind_, mode, owner, "" if kind_ == "d" else size)
        elif kind == "H":
            digest, _, path = rest.partition("  ")
            hashes[path] = digest
    return {p: (*m, hashes.get(p, "")) for p, m in meta.items()}


def snapshot_procs(c: Container) -> list[str]:
    """`user tty command` of every process, the digits of the command made N, without the snapshot's own processes."""
    done = c.exec(["sh", "-c", PROCS_SCRIPT], timeout=60)
    out = []
    for line in done.stdout.decode(errors="replace").splitlines():
        parts = line.split(None, 4)
        if len(parts) < 5 or SNAP in parts[4] or parts[4].startswith("ps -e -o pid="):
            continue
        out.append(f"{parts[2]} {re.sub(r'[0-9]+', 'N', parts[4])}")
    return sorted(out)


def changes(before: dict[str, Record], after: dict[str, Record]) -> dict[str, str]:
    """path -> kind of change, for every path that is not the same before and after."""
    out = {}
    for path in before.keys() | after.keys():
        a, b = before.get(path), after.get(path)
        if a == b:
            continue
        if a is None:
            assert b is not None
            out[path] = f"created {b[0]}"
        elif b is None:
            out[path] = f"removed {a[0]}"
        else:
            out[path] = f"changed {a[0]}" if a[0] == b[0] else f"changed {a[0]} to {b[0]}"
    return out


def proc_changes(before: list[str], after: list[str]) -> list[str]:
    a, b = Counter(before), Counter(after)
    return sorted([f"left {x}" for x in (b - a).elements()] + [f"gone {x}" for x in (a - b).elements()])


# --- one run --------------------------------------------------------------------------------------------------


@dataclass
class Run:
    tool: str
    end: str
    files: dict[str, str] = field(default_factory=dict)  # path -> kind of change
    procs: list[str] = field(default_factory=list)
    mid: set[str] = field(default_factory=set)  # paths seen while the session ran that were not there before
    local: list[str] = field(default_factory=list)  # processes of the client side that were left
    status: str = ""
    notes: list[str] = field(default_factory=list)


class Sampler:
    """The loop in the container, read here: the union of the paths it listed, apart from the first round."""

    def __init__(self, c: Container, n: int) -> None:
        self.n = n
        self.c = c
        self.proc = subprocess.Popen(  # noqa: S603
            [hostlab.docker(), "exec", "-i", c.name, "sh", "-c", LOOP_SCRIPT.format(n=n)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
        )
        self.rounds: list[set[str]] = [set()]
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()

    def _read(self) -> None:
        assert self.proc.stdout is not None
        for raw in self.proc.stdout:
            line = raw.decode(errors="replace").rstrip("\n")
            with self.lock:
                if line == "==SAMPLE":
                    self.rounds.append(set())
                elif line.startswith("S "):
                    self.rounds[-1].add(line[2:])

    def first_round(self, timeout: float = 20) -> None:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            with self.lock:
                if len(self.rounds) > 2:
                    return
            time.sleep(0.02)
        raise RuntimeError("the loop in the container listed nothing")

    def baseline(self) -> set[str]:
        with self.lock:
            return set().union(*self.rounds[:-1])

    def stop(self) -> set[str]:
        """End the loop in the container (by a pattern that does not match its own command), return all paths seen."""
        self.c.exec(["sh", "-c", f"pkill -f '[S]AMPLER-{self.n}'"], timeout=30)
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.thread.join(timeout=5)
        with self.lock:
            return set().union(*self.rounds[:-1])


def settle(c: Container, before: list[str], limit: float = 15) -> None:
    """Wait until the processes of the host are the ones of before, but at most `limit` seconds; then a second more."""
    end = time.monotonic() + limit
    while time.monotonic() < end and proc_changes(before, snapshot_procs(c)):
        time.sleep(0.5)
    time.sleep(1.0)


def pane_pid(pane: screens.Pane) -> int:
    return int(pane.tmux("display-message", "-p", "-t", "s", "#{pane_pid}").strip())


def pgrep(*args: str) -> list[int]:
    done = subprocess.run(["pgrep", *args], capture_output=True, text=True, timeout=30, check=False)  # noqa: S603, S607
    return [int(x) for x in done.stdout.split()]


def kill9(pids: list[int]) -> None:
    """SIGKILL for processes that this run started: its client and its proxy, by pid."""
    for pid in pids:
        if pid > 1 and pid != os.getpid():
            try:
                os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass


def end_session(c: Container, cl: hosts.Client, end: str, tmux: bool = False) -> None:
    if end == "exit":
        cl.line("exit")
        if tmux:  # the first `exit` ends the shell of tmux and with it the session; the shell of the tool is back
            cl.wait("the shell of the tool", hosts.at_prompt(hosts.UTF8))
            cl.line("exit")
    elif end == "tilde-dot":
        cl.type("\r")
        time.sleep(0.3)
        cl.type("~")
        time.sleep(0.5)
        cl.type(".")
    elif end == "kill-client":
        kill9(pgrep("-P", str(pane_pid(cl.pane))))
    elif end == "cut":
        kill9(pgrep("-f", f"exec -i {c.name} "))
    elif end == "kill-remote":
        out = c.sh(
            "ps -e -o pid -o sid -o tty -o args | awk 'NR > 1 && $1 == $2 && $3 ~ /^(pts|[0-9]+,)/ { print $1 }'"
        )
        pids = out.split()
        if not pids:
            raise RuntimeError("no session leader on a pts in the host")
        c.exec(["kill", "-9", *pids])
    else:
        raise ValueError(end)


def run_once(spec: hostlab.Spec, tool: str, end: str, options: tuple[str, ...], binary: Path | None, n: int) -> Run:
    run = Run(tool, end)
    tmux = tool == "shld" and "--tmux" in options  # the shell of the session is the one of tmux
    with Container(spec, WORK) as c:
        procs_before = snapshot_procs(c)
        files_before = snapshot_files(c)
        sampler = Sampler(c, n)
        sampler.first_round()
        base = sampler.baseline()
        try:
            with hosts.Client(c, spec, "lab", tool, options, binary=binary) as cl:
                if tmux and spec.bash:
                    cl.wait("tmux", lambda s: any(re.match(r"\[lab\] 0:", line) for line in s.lines))
                elif tool == "shld" and spec.bash:
                    cl.wait("prompt", hosts.at_prompt(hosts.UTF8))
                else:
                    cl.wait("login", lambda s: bool(s.text.strip()))
                cl.line("cd /tmp")
                cl.line("echo hello-r1")
                cl.wait("hello", lambda s: "hello-r1" in s.lines)
                time.sleep(3.0)
                try:
                    end_session(c, cl, end, tmux=tmux)
                except RuntimeError as exc:
                    run.notes.append(f"driver: {exc}; processes: {c.sh('ps -eo pid,sid,tty,user,args')}")
                try:
                    cl.wait("client ended", lambda s: "client status" in s.text)
                    found = re.search(r"client status \d+", cl.screen().text)
                    run.status = found[0] if found else "?"
                except screens.NotReached:
                    run.status = "client did not end"
                    run.notes.append("the client did not end within 20 s")
                run.mid = sampler.stop() - base
                settle(c, procs_before, 2 if tmux else 15)
                run.local = [x for x in local_processes(c) if "pgrep" not in x]
                run.procs = proc_changes(procs_before, snapshot_procs(c))
                run.files = changes(files_before, snapshot_files(c))
                # How long do they stay? (ControlPersist of the shared connection is 60 s.) Not asked for `--tmux`: its
                # server stays until somebody ends it, which is the point of the mode.
                if run.procs and not tmux:
                    started = time.monotonic()
                    while time.monotonic() - started < LATE and proc_changes(procs_before, snapshot_procs(c)):
                        time.sleep(1.0)
                    gone = not proc_changes(procs_before, snapshot_procs(c))
                    run.notes.append(
                        f"processes on the host gone after {time.monotonic() - started + 15:.0f} s"
                        if gone
                        else f"processes on the host still there after {LATE + 15} s"
                    )
                kill9([int(x.split(None, 1)[0]) for x in run.local])  # the leftovers of this run on this side, by pid
        finally:
            sampler.stop()
    return run


def local_processes(c: Container) -> list[str]:
    """Processes on this machine that belong to this host: their command line holds its directory or container."""
    done = subprocess.run(["ps", "-axo", "pid=,command="], capture_output=True, text=True, timeout=30, check=False)  # noqa: S603, S607
    return [
        line.strip()
        for line in done.stdout.splitlines()
        if (str(c.dir) in line or c.name in line)
        and "SAMPLER-" not in line
        and "screens-" not in line
        and " ps -axo" not in line
    ]


# --- comparison -----------------------------------------------------------------------------------------------


def _times(n: int) -> str:
    return "no" if n == 0 else "yes" if n == 1 else f"{n} times"


def compare(ssh: Run, tool: Run) -> dict[str, list[str]]:
    """What differs between plain `ssh` and the tool, by area. Empty lists everywhere: the same."""
    files = []
    for path in sorted(ssh.files.keys() | tool.files.keys()):
        a, b = ssh.files.get(path), tool.files.get(path)
        if a != b:
            files.append(f"{path}: ssh {a or 'no change'}, shld {b or 'no change'}")
    procs = []
    plain, wrapped = Counter(ssh.procs), Counter(tool.procs)  # by count: a second process of the same name is one more
    for item in sorted(plain.keys() | wrapped.keys()):
        if plain[item] != wrapped[item]:
            procs.append(f"{item}: ssh {_times(plain[item])}, shld {_times(wrapped[item])}")
    return {
        "files": files,
        "processes": procs,
        "loop": sorted(tool.mid - ssh.mid),
    }


def split_expected(
    diff: dict[str, list[str]], expected: dict[str, tuple[str, ...]]
) -> tuple[dict[str, list[str]], dict[str, list[str]], list[tuple[str, str]]]:
    """The entries of `diff` that a mode names are taken out: (the rest, the named ones by area, the patterns
    that matched no entry, as (area, pattern))."""
    rest: dict[str, list[str]] = {}
    named: dict[str, list[str]] = {}
    missing: list[tuple[str, str]] = []
    for area, items in diff.items():
        patterns = expected.get(area, ())
        rest[area] = [x for x in items if not any(re.search(p, x) for p in patterns)]
        named[area] = [x for x in items if any(re.search(p, x) for p in patterns)]
        missing += [(area, p) for p in patterns if not any(re.search(p, x) for x in items)]
    return rest, {k: v for k, v in named.items() if v}, missing


# --- null controls --------------------------------------------------------------------------------------------


def build_nulls(root: Path) -> dict[str, Path]:
    """A copy of the tree per null control with one more line at the end of the rc, built into its own binary."""
    repo = hostlab.REPO
    out: dict[str, Path] = {}
    tracked = subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), "ls-files", "-z"], capture_output=True, check=True, timeout=60
    ).stdout.split(b"\0")
    for kind, (code, _where) in NULLS.items():
        tree = root / f"tree-{kind}"
        binary = root / f"shld-{kind}"
        if binary.exists():
            out[kind] = binary
            continue
        for rel in (x.decode() for x in tracked if x):
            src = repo / rel
            if src.is_file() and (rel.startswith(("src/", "Cargo")) or rel in ("build.rs", "rust-toolchain.toml")):
                (tree / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, tree / rel)
        rc = tree / "src" / "bootstrap" / "rc.bash"
        rc.write_text(rc.read_text() + code)
        env = {**os.environ, "CARGO_TARGET_DIR": str(root / "target")}
        done = subprocess.run(  # noqa: S603, S607
            ["cargo", "build", "--locked", "--offline", "-q"],
            cwd=tree,
            env=env,
            capture_output=True,
            timeout=1800,
            check=False,
        )
        if done.returncode != 0:
            raise RuntimeError(
                f"build of the null control {kind} failed: {done.stderr.decode(errors='replace')[-500:]}"
            )
        shutil.copy2(root / "target" / "debug" / "shld", binary)
        out[kind] = binary
    return out


# --- main -----------------------------------------------------------------------------------------------------


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="residue.py")
    ap.add_argument("--hosts", default=",".join(R1_HOSTS))
    ap.add_argument("--ends", default=",".join(ENDS))
    ap.add_argument("--modes", default=",".join(MODES), help="the modes of hostlab.MODES to run")
    ap.add_argument("--parallel", type=int, default=PARALLEL)
    ap.add_argument("--no-nulls", action="store_true")
    args = ap.parse_args(argv)
    hostlab.exit_on_signals()
    names = [n for n in args.hosts.split(",") if n]
    ends = [e for e in args.ends.split(",") if e]
    wanted = [m for m in args.modes.split(",") if m]
    if [m for m in wanted if m not in MODES]:
        print(f"residue.py: unknown mode in {wanted}; known: {', '.join(MODES)}", file=sys.stderr)
        return 2
    missing = [n for n in names if not hostlab.image_exists(HOSTS[n])]
    if missing:
        print(f"residue.py: no image for {missing}; run lab/hosts.py --build", file=sys.stderr)
        return 2
    stamp = time.strftime("%Y%m%d-%H%M%S")
    root = WORK / f"residue-{stamp}"
    root.mkdir(parents=True)
    counter = iter(range(1, 10_000))
    code = 0
    plain_runs: dict[tuple[str, str, str], Run] = {}
    for mode, (options, _expected) in MODES.items():
        if mode not in wanted:
            continue
        jobs = [(n, tool, e) for n in names for e in ends for tool in ("ssh", "shld")]
        with ThreadPoolExecutor(max_workers=args.parallel) as pool:
            futures = {j: pool.submit(run_once, HOSTS[j[0]], j[1], j[2], options, None, next(counter)) for j in jobs}
            runs = {j: f.result() for j, f in futures.items()}
        if mode == "plain":
            plain_runs = runs
        print(f"mode {mode}")
        print(f"{'host':<10} {'end':<12} {'ssh status':<16} {'shld status':<16} {'files':<7} {'procs':<7} {'loop':<5}")
        for n in names:
            for e in ends:
                a, b = runs[(n, "ssh", e)], runs[(n, "shld", e)]
                diff, named, missing = split_expected(compare(a, b), EXPECTED.get(mode, {}).get(e, {}))
                bad = [k for k, v in diff.items() if v] + (["expected"] if missing else [])
                code |= 1 if bad else 0
                row = f"{n:<10} {e:<12} {a.status:<16} {b.status:<16} "
                print(row + " ".join(f"{('DIFF' if diff[k] else 'same'):<7}" for k in ("files", "processes", "loop")))
                for k in bad:
                    for item in diff.get(k, [])[:12]:
                        print(f"    {k}: {item}")
                for k, items in named.items():
                    for item in items[:12]:
                        print(f"    named by the mode ({mode}, {e}), {k}: {item}")
                for k, pattern in missing:
                    print(f"    EXPECTED by the mode ({mode}, {e}) and not there, {k}: {pattern}")
                for t, r in (("ssh", a), ("shld", b)):
                    for note in r.notes:
                        print(f"      {t} NOTE: {note}")
                    print(
                        f"    {t}: {len(r.files)} paths changed, {len(r.procs)} processes left or gone, "
                        f"{len(r.mid)} paths seen during the session, {len(r.local)} local processes left"
                    )
                    for path, kind in sorted(r.files.items())[:10]:
                        print(f"      {t} file: {path} ({kind})")
                    for item in sorted(r.mid)[:6]:
                        print(f"      {t} during the session: {item}")
                    for item in r.procs[:6]:
                        print(f"      {t} process: {item}")
                    for item in r.local[:4]:
                        print(f"      {t} local: {item}")
        (root / f"result-{mode}.json").write_text(
            json.dumps({"|".join(j): vars(r) | {"mid": sorted(r.mid)} for j, r in runs.items()}, indent=1)
        )
    if not args.no_nulls and "plain" in wanted:
        code |= nulls(root, MODES["plain"][0], plain_runs, counter)
    print("residue.py:", "same as plain ssh everywhere" if code == 0 else "RED")
    return code


def nulls(root: Path, options: tuple[str, ...], runs: dict[tuple[str, str, str], Run], counter) -> int:  # noqa: ANN001
    print("null controls (each must show in the place named):")
    binaries = build_nulls(root)
    spec = HOSTS["debian13"]
    base = runs.get(("debian13", "ssh", "exit")) or run_once(spec, "ssh", "exit", options, None, next(counter))
    code = 0
    for kind, (_code, where) in NULLS.items():
        r = run_once(spec, "shld", "exit", options, binaries[kind], next(counter))
        diff = compare(base, r)
        seen = [k for k, v in diff.items() if v]
        ok = where in seen and (kind != "transient" or seen == ["loop"])
        print(f"  {'ok  ' if ok else 'FAIL'} {kind}: shows in {seen or 'nothing'}, wanted {where}")
        code |= 0 if ok else 1
        if kind == "file":
            # What a mode names does not hide a difference that it did not name: the planted file is still there.
            rest, _named, _missing = split_expected(diff, EXPECTED["tmux"]["exit"])
            hidden = not any("shld-null-file" in x for x in rest["files"])
            print(
                f"  {'FAIL' if hidden else 'ok  '} naming: a planted file stays a difference with the names of a mode"
            )
            code |= 1 if hidden else 0
    # A named difference that is not there is red: the same ends of a plain session lack the server of tmux.
    shown_ends = [e for e in ("tilde-dot", "cut") if ("debian13", "ssh", e) in runs and ("debian13", "shld", e) in runs]
    for e in shown_ends:
        _rest, _named, missing = split_expected(
            compare(runs[("debian13", "ssh", e)], runs[("debian13", "shld", e)]), EXPECTED["tmux"][e]
        )
        print(
            f"  {'ok  ' if missing else 'FAIL'} naming: a plain session lacks what tmux names ({e}): "
            f"{len(missing)} missing"
        )
        code |= 0 if missing else 1
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
