from __future__ import annotations

from pathlib import Path

from .paths import CONFIG_DIR, CONFIG_OVERRIDES_DIR
from .settings import Settings


def _override(module: str, filename: str) -> Path | None:
    path = CONFIG_OVERRIDES_DIR / module / filename
    return path if path.is_file() else None


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


_BRIDGE_PLUGINS = {
    "snowflake": "snowflake",
    "obfs4": "obfs4",
    "obfs3": "obfs3",
    "scramblesuit": "scramblesuit",
    "meek": "meek_lite",
    "meek_lite": "meek_lite",
    "webtunnel": "webtunnel",
}


def _bridge_block(settings: Settings) -> str:
    bridge_lines: list[str] = []
    for raw in settings.tor_bridges.splitlines():
        line = raw.strip()
        if not line:
            continue
        lowered = line.lower()
        if lowered.startswith("bridge "):
            bridge_lines.append(line)
        elif lowered.startswith(
            ("obfs4 ", "snowflake ", "webtunnel ", "meek ", "obfs3 ", "scramblesuit ")
        ):
            bridge_lines.append("Bridge " + line)
    if not bridge_lines:
        return ""
    from .bridges import ensure_pluggable_transport

    transport = ensure_pluggable_transport()
    plugins: list[str] = []
    for line in bridge_lines:
        parts = line.split()
        if len(parts) >= 3:
            plugin = _BRIDGE_PLUGINS.get(parts[1].lower())
            if plugin and plugin not in plugins:
                plugins.append(plugin)
    block = ["UseBridges 1"]
    for plugin in plugins:
        block.append(f"ClientTransportPlugin {plugin} exec {transport}")
    block.extend(bridge_lines)
    return "\n".join(block) + "\n"


def tor_config(settings: Settings) -> Path:
    override = _override("tor", "torrc")
    if override is not None:
        return override
    bridge_block = _bridge_block(settings)
    content = f"""# PrivNet: конфигурация создана автоматически.
# Чтобы использовать свой конфиг, положите файл в configs/tor/torrc
SocksPort 127.0.0.1:{settings.tor_socks_port}
ControlPort 127.0.0.1:{settings.tor_control_port}
HTTPTunnelPort 127.0.0.1:{settings.tor_http_port}
CookieAuthentication 1
ClientOnly 1
{bridge_block}Log notice stdout
"""
    return _write(CONFIG_DIR / "tor" / "torrc", content)


def i2pd_config(settings: Settings) -> Path:
    override = _override("i2pd", "i2pd.conf")
    if override is not None:
        return override
    content = f"""# PrivNet: конфигурация создана автоматически.
[httpproxy]
enabled = true
address = 127.0.0.1
port = {settings.i2p_http_port}

[socksproxy]
enabled = true
address = 127.0.0.1
port = {settings.i2p_socks_port}

[http]
enabled = true
address = 127.0.0.1
port = {settings.i2p_console_port}
"""
    return _write(CONFIG_DIR / "i2pd" / "i2pd.conf", content)


def dnscrypt_config(settings: Settings) -> Path:
    override = _override("dnscrypt", "dnscrypt-proxy.toml")
    if override is not None:
        return override
    content = f"""# PrivNet: конфигурация создана автоматически.
listen_addresses = ['127.0.0.1:{settings.dnscrypt_port}']
max_clients = 250
ipv4_servers = true
ipv6_servers = false
dnscrypt_servers = true
doh_servers = true
require_dnssec = true
require_nolog = true
require_nofilter = true
timeout = 5000
keepalive = 30
log_level = 2

[sources]
  [sources.'public-resolvers']
  urls = ['https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/public-resolvers.md', 'https://download.dnscrypt.info/resolvers-list/v3/public-resolvers.md']
  cache_file = 'public-resolvers.md'
  minisign_key = 'RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3'
  refresh_delay = 72
  prefix = ''
"""
    return _write(CONFIG_DIR / "dnscrypt" / "dnscrypt-proxy.toml", content)
