"""The program of an attacker on the host, for the tests of `shsu` (test_shsu.py). It runs in the background of the
session as the same user, and does what such a program can: it reads the identifier of readiness of the request from
the command line of `sudo` (`ps` shows it), and when the test says so (the file TRIGGER exists) it writes a fake `RDY`
to the terminal.

  python3 attack_rdy.py TRIGGER LOG MODE [ID]

MODE: `rdy` the fake `RDY` with the identifier it saw; `rdy-twice` the same two times (both end with status 3 and
write nothing when TRIGGER came before it had seen an identifier: the test waits for LOG before it fires);
`rdy-given` the `RDY` of the identifier ID (the test learned it elsewhere);
`rdy-wrong-id` the `RDY` of an identifier that no request has;
`req-wrong-mark` a `REQ` under a wrong `M`, then the `RDY` of that identifier. The identifier it saw is written to LOG
at once (the test reads it). It never ends before TRIGGER exists, for at most 120 s.
"""

import os
import re
import subprocess
import sys
import time

trigger, log, mode = sys.argv[1:4]
given = sys.argv[4] if len(sys.argv) > 4 else ""
IDENTIFIER = re.compile(r"bash --norc -c .*SHD:([0-9a-f]{32}):RDY.* shsu ")
seen = None
end = time.monotonic() + 120
while time.monotonic() < end and not os.path.exists(trigger):
    found = IDENTIFIER.search(
        subprocess.run(["ps", "-axo", "command="], capture_output=True, text=True, errors="replace").stdout
    )
    if found and found.group(1) != seen:
        seen = found.group(1)
        with open(log, "w") as f:
            f.write(seen)
    time.sleep(0.03)
if not os.path.exists(trigger):
    sys.exit(1)
if mode in ("rdy", "rdy-twice") and seen is None:
    # These modes attack with the identifier that `ps` showed. No substitute: a fake `RDY` of another identifier is the
    # attack of another mode, and a test that fires too early would pass or fail for the wrong reason.
    sys.exit(3)

other = "5a" * 16
tty = os.open("/dev/tty", os.O_WRONLY)


def rdy(identifier: str) -> bytes:
    return f"\x01SHD:{identifier}:RDY\x01".encode()


if mode == "rdy":
    os.write(tty, rdy(seen))
elif mode == "rdy-twice":
    os.write(tty, rdy(seen))
    time.sleep(0.2)
    os.write(tty, rdy(seen))
elif mode == "rdy-given":
    os.write(tty, rdy(given))
elif mode == "rdy-wrong-id":
    os.write(tty, rdy(other))
elif mode == "req-wrong-mark":
    os.write(tty, f"\x1b]7711;{'0f' * 16};REQ;{other}\x07".encode())
    os.write(tty, rdy(other))
else:
    sys.exit(2)
