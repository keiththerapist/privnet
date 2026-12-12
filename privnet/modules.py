from __future__ import annotations

from .configgen import dnscrypt_config, i2pd_config, tor_config
from .logbus import LogBus
from .paths import DATA_DIR
from .services import ManagedService
from .settings import Settings


def build_services(settings: Settings, log: LogBus) -> dict[str, ManagedService]:
    tor_dir = DATA_DIR / "tor"
    i2p_dir = DATA_DIR / "i2p"
    dnscrypt_dir = DATA_DIR / "dnscrypt"
    dpi_dir = DATA_DIR / "byedpi"
    for path in (tor_dir, i2p_dir, dnscrypt_dir, dpi_dir):
        path.mkdir(parents=True, exist_ok=True)

    def tor_args() -> list[str]:
        args = ["-f", str(tor_config(settings)), "--DataDirectory", str(tor_dir)]
        for name, flag in (("geoip", "--GeoIPFile"), ("geoip6", "--GeoIPv6File")):
            path = tor_dir / name
            if path.is_file():
                args += [flag, str(path)]
        return args

    def i2p_args() -> list[str]:
        return [
            f"--conf={i2pd_config(settings)}",
            f"--datadir={i2p_dir}",
            "--log=stdout",
            "--loglevel=info",
        ]

    def dnscrypt_args() -> list[str]:
        return ["-config", str(dnscrypt_config(settings))]

    def dpi_args() -> list[str]:
        return [
            "--ip",
            "127.0.0.1",
            "--port",
            str(settings.byedpi_port),
            *settings.byedpi_args.split(),
        ]

    return {
        "tor": ManagedService("tor", "Tor", "tor.exe", tor_args, tor_dir, log),
        "i2p": ManagedService("i2p", "I2P", "i2pd.exe", i2p_args, i2p_dir, log),
        "dnscrypt": ManagedService(
            "dnscrypt",
            "DNSCrypt",
            "dnscrypt-proxy.exe",
            dnscrypt_args,
            dnscrypt_dir,
            log,
        ),
        "dpi": ManagedService("dpi", "ByeDPI", "ciadpi.exe", dpi_args, dpi_dir, log),
    }
