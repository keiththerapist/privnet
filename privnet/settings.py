from __future__ import annotations

import json
from dataclasses import asdict, dataclass, fields

from .paths import SETTINGS_FILE

PROXY_TARGETS = {
    "tor-socks": "Tor · SOCKS",
    "tor-http": "Tor · HTTP",
    "i2p-http": "I2P · HTTP",
    "byedpi-socks": "ByeDPI · SOCKS",
}


@dataclass
class Settings:
    tor_socks_port: int = 9050
    tor_http_port: int = 8118
    tor_control_port: int = 9051
    i2p_http_port: int = 4444
    i2p_socks_port: int = 4447
    i2p_console_port: int = 7071
    dnscrypt_port: int = 53
    byedpi_port: int = 1081
    byedpi_args: str = "--split 1 --disorder 3+s --mod-http=h,d --auto=torst --tlsrec 1+s"
    proxy_target: str = "tor-socks"
    close_to_tray: bool = False
    tor_bridges: str = ""

    def proxy_server(self) -> str | None:
        if self.proxy_target == "tor-socks":
            return f"socks=127.0.0.1:{self.tor_socks_port}"
        if self.proxy_target == "tor-http":
            return (
                f"http=127.0.0.1:{self.tor_http_port};"
                f"https=127.0.0.1:{self.tor_http_port}"
            )
        if self.proxy_target == "i2p-http":
            return (
                f"http=127.0.0.1:{self.i2p_http_port};"
                f"https=127.0.0.1:{self.i2p_http_port}"
            )
        if self.proxy_target == "byedpi-socks":
            return f"socks=127.0.0.1:{self.byedpi_port}"
        return None

    @classmethod
    def load(cls) -> "Settings":
        try:
            data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return cls()
        known = {field.name for field in fields(cls)}
        return cls(**{key: value for key, value in data.items() if key in known})

    def save(self) -> None:
        SETTINGS_FILE.parent.mkdir(parents=True, exist_ok=True)
        SETTINGS_FILE.write_text(
            json.dumps(asdict(self), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
