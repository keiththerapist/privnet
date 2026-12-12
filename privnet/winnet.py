from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from .paths import BASE_DIR, DNS_BACKUP_FILE, PROXY_BACKUP_FILE

INTERNET_SETTINGS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"


def is_windows() -> bool:
    return os.name == "nt"


def is_admin() -> bool:
    if not is_windows():
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


def _run(command: list[str], encoding: str = "utf-8") -> tuple[int, str]:
    try:
        proc = subprocess.run(command, capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)
    raw = (proc.stdout or b"") + (proc.stderr or b"")
    text = raw.decode(encoding, "replace").strip()
    return proc.returncode, text


def _powershell(script: str) -> tuple[int, str]:
    prefix = "$OutputEncoding = [Console]::OutputEncoding = [Text.Encoding]::UTF8; "
    return _run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", prefix + script]
    )


# ---------------------------------------------------------------------------
# Системный прокси (WinINET)
# ---------------------------------------------------------------------------


def read_proxy() -> dict[str, Any]:
    import winreg

    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY) as key:
        try:
            enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
        except FileNotFoundError:
            enabled = 0
        try:
            server, _ = winreg.QueryValueEx(key, "ProxyServer")
        except FileNotFoundError:
            server = ""
        try:
            auto_config, _ = winreg.QueryValueEx(key, "AutoConfigURL")
        except FileNotFoundError:
            auto_config = ""
    return {
        "enabled": bool(enabled),
        "server": str(server),
        "auto_config_url": str(auto_config),
    }


def _write_proxy(enabled: bool, server: str) -> None:
    import winreg

    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, 0, winreg.KEY_SET_VALUE
    ) as key:
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1 if enabled else 0)
        winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, server)
    _refresh_internet_settings()


def _write_auto_config(url: str | None) -> None:
    import winreg

    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, 0, winreg.KEY_SET_VALUE
    ) as key:
        if url:
            winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ, url)
        else:
            try:
                winreg.DeleteValue(key, "AutoConfigURL")
            except FileNotFoundError:
                pass
    _refresh_internet_settings()


def _refresh_internet_settings() -> None:
    try:
        wininet = ctypes.windll.Wininet
        wininet.InternetSetOptionW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_int,
        ]
        wininet.InternetSetOptionW.restype = ctypes.c_int
        wininet.InternetSetOptionW(None, 39, None, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
        wininet.InternetSetOptionW(None, 37, None, 0)  # INTERNET_OPTION_REFRESH
    except Exception:  # noqa: BLE001
        pass


def _load_proxy_backup() -> dict[str, Any] | None:
    try:
        data = json.loads(PROXY_BACKUP_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    if "original" in data:
        return data
    # старый формат: файл содержал сами настройки прокси
    return {"original": data, "applied": None}


def enable_system_proxy(server: str) -> None:
    current = read_proxy()
    backup = _load_proxy_backup()
    if backup is None:
        backup = {"original": current, "applied": server}
    else:
        backup["applied"] = server
    PROXY_BACKUP_FILE.write_text(
        json.dumps(backup, ensure_ascii=False), encoding="utf-8"
    )
    if current.get("auto_config_url"):
        _write_auto_config(None)
    _write_proxy(True, server)


def restore_system_proxy() -> str:
    """Возвращает прежние настройки прокси, если мы их меняли."""
    backup = _load_proxy_backup()
    if backup is None:
        return "Нет сохранённых настроек прокси."
    original = backup.get("original") or {}
    applied = backup.get("applied")
    current = read_proxy()
    if (
        applied
        and current.get("enabled")
        and current.get("server")
        and current.get("server") != applied
    ):
        return (
            "Прокси уже изменён другой программой "
            f"(сейчас: {current.get('server')}). Не восстанавливаю, "
            "чтобы не сломать её настройки; резервная копия сохранена."
        )
    _write_proxy(bool(original.get("enabled")), str(original.get("server") or ""))
    _write_auto_config(str(original.get("auto_config_url") or "") or None)
    try:
        PROXY_BACKUP_FILE.unlink()
    except OSError:
        pass
    return "Системный прокси восстановлен."


# ---------------------------------------------------------------------------
# Системный DNS
# ---------------------------------------------------------------------------


def active_adapters() -> list[str]:
    code, output = _powershell(
        "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } "
        "| Select-Object -ExpandProperty Name"
    )
    if code != 0:
        return []
    return [line.strip() for line in output.splitlines() if line.strip()]


def read_dns_servers() -> dict[str, list[str]]:
    script = (
        "Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object { "
        '"$($_.InterfaceAlias)|||$($_.ServerAddresses -join \',\')" }'
    )
    code, output = _powershell(script)
    result: dict[str, list[str]] = {}
    if code != 0:
        return result
    for line in output.splitlines():
        if "|||" not in line:
            continue
        name, servers = line.split("|||", 1)
        result[name.strip()] = [item.strip() for item in servers.split(",") if item.strip()]
    return result


def _apply_dns(adapter: str, servers: list[str]) -> list[str]:
    errors: list[str] = []
    if not servers:
        code, output = _run(
            ["netsh", "interface", "ipv4", "set", "dns", f"name={adapter}", "source=dhcp"],
            encoding="cp866",
        )
        if code != 0:
            errors.append(f"{adapter}: {output}")
        return errors

    code, output = _run(
        ["netsh", "interface", "ipv4", "set", "dns", f"name={adapter}", "static", servers[0], "primary"],
        encoding="cp866",
    )
    if code != 0:
        errors.append(f"{adapter}: {output}")
        return errors
    for index, server in enumerate(servers[1:], start=2):
        code, output = _run(
            ["netsh", "interface", "ipv4", "add", "dns", f"name={adapter}", server, f"index={index}"],
            encoding="cp866",
        )
        if code != 0:
            errors.append(f"{adapter}: {output}")
    return errors


def enable_system_dns(server: str = "127.0.0.1") -> tuple[bool, str]:
    if not is_admin():
        return False, "Для изменения DNS нужны права администратора."
    adapters = active_adapters()
    if not adapters:
        return False, "Не удалось найти активные сетевые адаптеры."
    if not DNS_BACKUP_FILE.exists():
        current = read_dns_servers()
        backup = {adapter: current.get(adapter, []) for adapter in adapters}
        try:
            DNS_BACKUP_FILE.write_text(
                json.dumps(backup, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        except OSError as exc:
            return False, f"Не удалось сохранить текущие DNS: {exc}"

    errors: list[str] = []
    for adapter in adapters:
        errors.extend(_apply_dns(adapter, [server]))
    if errors:
        return False, "DNS изменён не полностью:\n" + "\n".join(errors[:5])
    return True, f"DNS {server} применён: {', '.join(adapters)}."


def restore_system_dns() -> tuple[bool, str]:
    if not DNS_BACKUP_FILE.exists():
        return True, "Нет сохранённых настроек DNS."
    if not is_admin():
        return False, "Для восстановления DNS нужны права администратора."
    try:
        backup = json.loads(DNS_BACKUP_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        backup = {}

    errors: list[str] = []
    for adapter, servers in backup.items():
        errors.extend(_apply_dns(adapter, list(servers)))
    try:
        DNS_BACKUP_FILE.unlink()
    except OSError:
        pass
    if errors:
        return False, "DNS восстановлен не полностью:\n" + "\n".join(errors[:5])
    return True, "Системный DNS восстановлен."


# ---------------------------------------------------------------------------
# Прочее
# ---------------------------------------------------------------------------


def open_path(path: Path) -> None:
    try:
        os.startfile(str(path))  # type: ignore[attr-defined]
    except OSError:
        subprocess.Popen(["explorer", str(path)])


def restart_as_admin() -> bool:
    if is_admin():
        return False
    if getattr(sys, "frozen", False):
        executable = sys.executable
        params = subprocess.list2cmdline(sys.argv[1:])
    else:
        executable = sys.executable
        params = subprocess.list2cmdline([str(BASE_DIR / "main.py"), *sys.argv[1:]])
    try:
        shell32 = ctypes.windll.shell32
        shell32.ShellExecuteW.restype = ctypes.c_void_p
        result = shell32.ShellExecuteW(
            None, "runas", executable, params, str(BASE_DIR), 1
        )
    except Exception:  # noqa: BLE001
        return False
    return bool(result) and int(result) > 32
