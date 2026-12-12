from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from privnet.settings import Settings

lines = [
    line.strip()
    for line in Settings.load().tor_bridges.splitlines()
    if line.strip()
]


def reachable(line: str) -> str | None:
    parts = line.split()
    if len(parts) < 3:
        return None
    host, _, port = parts[1].rpartition(":")
    sock = socket.socket()
    sock.settimeout(4)
    try:
        sock.connect((host, int(port)))
        return line
    except (OSError, ValueError):
        return None
    finally:
        sock.close()


with ThreadPoolExecutor(max_workers=32) as pool:
    alive = [item for item in pool.map(reachable, lines) if item]

print("total:", len(lines), "| reachable:", len(alive))
for line in alive:
    parts = line.split()
    print(" ", parts[1], parts[2][:12])
Path("bridges_alive.txt").write_text("\n".join(alive), encoding="utf-8")
