from __future__ import annotations

import csv
import os
import socket
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .settings import Settings
from .winnet import active_adapters, read_dns_servers, read_proxy

# Известные программы обхода блокировок / VPN / прокси, которые могут работать рядом.
KNOWN_TOOLS: dict[str, tuple[str, str]] = {
    "nym-vpnd.exe": ("NymVPN", "VPN / микснет"),
    "nymvpn.exe": ("NymVPN", "VPN / микснет"),
    "amneziavpn-service.exe": ("AmneziaVPN", "VPN"),
    "amneziavpn.exe": ("AmneziaVPN", "VPN"),
    "ciadpi.exe": ("ByeDPI", "обход DPI"),
    "winws.exe": ("Zapret", "обход DPI"),
    "goodbyedpi.exe": ("GoodbyeDPI", "обход DPI"),
    "hiddify.exe": ("Hiddify", "VPN / прокси"),
    "hiddify-cli.exe": ("Hiddify", "VPN / прокси"),
    "sing-box.exe": ("sing-box", "прокси / VPN"),
    "xray.exe": ("Xray", "прокси / VPN"),
    "v2rayn.exe": ("v2rayN", "прокси / VPN"),
    "nekobox.exe": ("NekoBox", "прокси / VPN"),
    "nekoray.exe": ("NekoRay", "прокси / VPN"),
    "clash-verge.exe": ("Clash Verge", "прокси / VPN"),
    "mihomo.exe": ("Mihomo / Clash", "прокси / VPN"),
    "clash.exe": ("Clash", "прокси / VPN"),
    "warp-svc.exe": ("Cloudflare WARP", "VPN"),
    "psiphon3.exe": ("Psiphon", "обход блокировок"),
    "lantern.exe": ("Lantern", "обход блокировок"),
    "shadowsocks.exe": ("Shadowsocks", "прокси / VPN"),
    "outline.exe": ("Outline", "VPN"),
    "wireguard.exe": ("WireGuard", "VPN"),
    "openvpn.exe": ("OpenVPN", "VPN"),
    "openvpn-gui.exe": ("OpenVPN", "VPN"),
    "tun2socks.exe": ("tun2socks", "прокси"),
    "tor.exe": ("Tor", "анонимная сеть"),
    "i2pd.exe": ("I2P", "анонимная сеть"),
    "dnscrypt-proxy.exe": ("DNSCrypt", "DNS"),
}


@dataclass
class PortStatus:
    label: str
    port: int
    free: bool
    owner: str = ""


@dataclass
class ToolStatus:
    name: str
    kind: str
    pids: list[int] = field(default_factory=list)


@dataclass
class ConflictReport:
    ports: list[PortStatus]
    tools: list[ToolStatus]
    proxy_enabled: bool
    proxy_server: str
    dns: dict[str, list[str]]
    adapters: list[str]
    notes: list[str]

    def busy_ports(self) -> list[PortStatus]:
        return [item for item in self.ports if not item.free]

    def as_text(self) -> str:
        lines: list[str] = ["Порты", "------"]
        for item in self.ports:
            state = "свободен" if item.free else f"ЗАНЯТ ({item.owner or 'неизвестный процесс'})"
            lines.append(f"  {item.label:<22} {item.port:>6}   {state}")
        lines.append("")
        lines.append("Другие сетевые программы")
        lines.append("------------------------")
        if self.tools:
            for tool in self.tools:
                pids = ", ".join(str(pid) for pid in tool.pids)
                lines.append(f"  {tool.name:<16} {tool.kind:<20} PID {pids}")
        else:
            lines.append("  не обнаружены")
        lines.append("")
        proxy = "включён" if self.proxy_enabled else "выключен"
        if self.proxy_server:
            proxy += f" ({self.proxy_server})"
        lines.append(f"Системный прокси: {proxy}")
        lines.append("")
        lines.append("DNS")
        lines.append("---")
        for adapter in self.adapters:
            servers = self.dns.get(adapter, [])
            lines.append(
                f"  {adapter}: {', '.join(servers) if servers else 'автоматически'}"
            )
        lines.append("")
        lines.append("Примечания")
        lines.append("----------")
        if self.notes:
            for note in self.notes:
                lines.append(f"  • {note}")
        else:
            lines.append("  Конфликтов не обнаружено.")
        return "\n".join(lines)


def is_port_free(port: int, host: str = "127.0.0.1") -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def port_owner(port: int) -> str:
    for pid in _listening_ports().get(port, set()):
        path = _process_path(pid)
        return Path(path).name if path else f"PID {pid}"
    return "неизвестный процесс"


def _process_path(pid: int) -> str:
    if os.name != "nt":
        return ""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.windll.kernel32
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return ""
    try:
        size = wintypes.DWORD(32768)
        buffer = ctypes.create_unicode_buffer(size.value)
        if kernel32.QueryFullProcessImageNameW(
            handle, 0, buffer, ctypes.byref(size)
        ):
            return buffer.value
        return ""
    finally:
        kernel32.CloseHandle(handle)


def _listening_ports() -> dict[int, set[int]]:
    result: dict[int, set[int]] = {}
    try:
        proc = subprocess.run(
            ["netstat", "-ano", "-p", "TCP"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return result
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0].upper() != "TCP":
            continue
        if parts[3].upper() != "LISTENING":
            continue
        try:
            port = int(parts[1].rsplit(":", 1)[1])
            pid = int(parts[4])
        except (ValueError, IndexError):
            continue
        result.setdefault(port, set()).add(pid)
    return result


def _running_processes() -> list[tuple[str, int]]:
    try:
        proc = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    rows: list[tuple[str, int]] = []
    for row in csv.reader(proc.stdout.splitlines()):
        if len(row) >= 2 and row[1].strip().isdigit():
            rows.append((row[0].strip().lower(), int(row[1])))
    return rows


def _port_entries(settings: Settings) -> list[tuple[str, int]]:
    return [
        ("Tor SOCKS", settings.tor_socks_port),
        ("Tor HTTP", settings.tor_http_port),
        ("Tor Control", settings.tor_control_port),
        ("I2P HTTP", settings.i2p_http_port),
        ("I2P SOCKS", settings.i2p_socks_port),
        ("I2P консоль", settings.i2p_console_port),
        ("DNSCrypt DNS", settings.dnscrypt_port),
    ]


def find_free_port(start: int, tries: int = 200) -> int | None:
    for port in range(start, min(start + tries, 65536)):
        if is_port_free(port):
            return port
    return None


def scan_conflicts(
    settings: Settings, exclude_pids: set[int] | None = None
) -> ConflictReport:
    exclude_pids = exclude_pids or set()
    listeners = _listening_ports()
    processes = _running_processes()

    ports: list[PortStatus] = []
    for label, port in _port_entries(settings):
        free = is_port_free(port)
        owner = ""
        if not free:
            names: list[str] = []
            for pid in listeners.get(port, set()):
                path = _process_path(pid)
                names.append(Path(path).name if path else f"PID {pid}")
            if not names:
                names = [f"PID {pid}" for pid in sorted(listeners.get(port, set()))]
            owner = ", ".join(dict.fromkeys(names)) if names else "неизвестный процесс"
        ports.append(PortStatus(label, port, free, owner))

    tools: dict[str, ToolStatus] = {}
    for name, pid in processes:
        if pid in exclude_pids:
            continue
        known = KNOWN_TOOLS.get(name)
        if known is None:
            continue
        display, kind = known
        entry = tools.setdefault(display, ToolStatus(display, kind))
        if pid not in entry.pids:
            entry.pids.append(pid)

    proxy = read_proxy()
    dns = read_dns_servers()
    adapters = active_adapters() or list(dns)

    notes: list[str] = []
    tool_names = set(tools)
    if "NymVPN" in tool_names:
        notes.append(
            "NymVPN использует DNS на 127.127.241.247:53 и управляет маршрутами. "
            "Смена системного DNS может повлиять на его работу."
        )
    if "AmneziaVPN" in tool_names:
        notes.append(
            "AmneziaVPN может менять маршруты и DNS при подключении. "
            "Проверьте DNS после его включения."
        )
    if "ByeDPI" in tool_names:
        notes.append(
            "ByeDPI слушает SOCKS 1080. PrivNet этот порт не использует, "
            "конфликта нет, но не направляйте оба прокси в одну цепочку без нужды."
        )
    if "Zapret" in tool_names:
        notes.append(
            "Zapret/winws работает на уровне пакетов. Обычно совместим с Tor/I2P, "
            "но может влиять на скорость и устойчивость соединений."
        )
    busy = [item for item in ports if not item.free]
    if busy:
        details = ", ".join(f"{item.label}:{item.port}" for item in busy)
        notes.append(
            f"Занятые порты ({details}). Измените порты в настройках "
            "или закройте занявшие их программы."
        )
    if proxy["enabled"] and proxy["server"]:
        notes.append(
            f"Системный прокси уже включён другой программой: {proxy['server']}. "
            "PrivNet сохранит его и восстановит после отключения."
        )

    return ConflictReport(
        ports=ports,
        tools=sorted(tools.values(), key=lambda item: item.name),
        proxy_enabled=bool(proxy["enabled"]),
        proxy_server=str(proxy["server"]),
        dns=dns,
        adapters=adapters,
        notes=notes,
    )
