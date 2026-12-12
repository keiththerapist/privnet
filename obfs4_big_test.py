from __future__ import annotations

import re
import time

from privnet.configgen import tor_config
from privnet.logbus import LogBus
from privnet.paths import DATA_DIR
from privnet.services import ManagedService
from privnet.settings import Settings

settings = Settings.load()
settings.tor_socks_port = 19050
settings.tor_http_port = 18118
settings.tor_control_port = 19051
bridges = [line for line in settings.tor_bridges.splitlines() if line.strip()]
print("bridges:", len(bridges), flush=True)

data_dir = DATA_DIR / "tor-bridges-test"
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

deadline = time.time() + 480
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
    for line in tail[-10:]:
        print(" ", line)
finally:
    tor.stop()
