from __future__ import annotations

import re
import shutil
import time
from pathlib import Path

from privnet.configgen import tor_config
from privnet.logbus import LogBus
from privnet.paths import DATA_DIR
from privnet.services import ManagedService
from privnet.settings import Settings

lines = [
    line.strip()
    for line in Path("bridges_alive.txt").read_text(encoding="utf-8").splitlines()
    if line.strip()
]
by_address: dict[str, str] = {}
for line in lines:
    address = line.split()[1]
    by_address[address] = line  # Tor оставляет последнюю строку для адреса
bridges = list(by_address.values())
print("unique reachable bridges:", len(bridges), flush=True)

settings = Settings.load()
settings.tor_socks_port = 19050
settings.tor_http_port = 18118
settings.tor_control_port = 19051
settings.tor_bridges = "\n".join(bridges)

data_dir = DATA_DIR / "tor-alive-test"
shutil.rmtree(data_dir, ignore_errors=True)
data_dir.mkdir(parents=True, exist_ok=True)
tor_data = DATA_DIR / "tor"
args = ["-f", str(tor_config(settings)), "--DataDirectory", str(data_dir)]
for name, flag in (("geoip", "--GeoIPFile"), ("geoip6", "--GeoIPv6File")):
    path = tor_data / name
    if path.is_file():
        args += [flag, str(path)]

log = LogBus()
tor = ManagedService("tor", "Tor", "tor.exe", lambda: args, data_dir, log)
assert tor.start()

deadline = time.time() + 420
best = 0
tail: list[str] = []
try:
    while time.time() < deadline and tor.state.value == "running":
        for _ts, _src, _lvl, message in log.drain():
            lowered = message.lower()
            if (
                "bootstrapped" in lowered
                or "problem bootstrapping" in lowered
                or "failed to find node" in lowered
            ):
                tail.append(message)
                match = re.search(r"Bootstrapped (\d+)%", message)
                if match:
                    value = int(match.group(1))
                    if value != best:
                        best = value
                        print("progress:", best, "%", flush=True)
        if best >= 100:
            break
        time.sleep(1)
    print("FINAL best bootstrap:", best, "| state:", tor.state)
    for line in tail[-12:]:
        print(" ", line)
finally:
    tor.stop()
