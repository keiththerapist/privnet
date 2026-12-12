from __future__ import annotations

import time

from privnet.logbus import LogBus
from privnet.modules import build_services
from privnet.settings import Settings

settings = Settings.load()
settings.tor_socks_port = 19050
settings.tor_http_port = 18118
settings.tor_control_port = 19051
log = LogBus()
services = build_services(settings, log)
tor = services["tor"]
print("start:", tor.start())
time.sleep(15)
print("state:", tor.state)
for _ts, _src, _lvl, message in log.drain():
    print(message)
tor.stop()
