"""A `ProxyCommand` program for the lab: standard input and output are joined to a TCP port on this machine.

    python3 tcp_cat.py PORT

The lab test that stops the network uses it with `lab/delay_proxy.py`, so that there is one process to stop.
"""

from __future__ import annotations

import os
import select
import socket
import sys


def main() -> int:
    link = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
    while True:
        ready = select.select([0, link], [], [])[0]
        if 0 in ready:
            data = os.read(0, 65536)
            if not data:
                return 0
            link.sendall(data)
        if link in ready:
            data = link.recv(65536)
            if not data:
                return 0
            os.write(1, data)


if __name__ == "__main__":
    sys.exit(main())
