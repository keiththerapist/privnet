from __future__ import annotations

import json
import re
import shutil
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

from .logbus import LogBus
from .paths import BIN_DIR, DATA_DIR

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) PrivNet/0.1"
TOR_LISTINGS = (
    "https://dist.torproject.org/torbrowser/",
    "https://archive.torproject.org/tor-package-archive/torbrowser/",
)
GITHUB_API = "https://api.github.com/repos/{repo}/releases/latest"


def _request(url: str) -> urllib.request.Request:
    return urllib.request.Request(url, headers={"User-Agent": USER_AGENT})


def _fetch_text(url: str) -> str:
    with urllib.request.urlopen(_request(url), timeout=60) as response:
        return response.read().decode("utf-8", "replace")


def _fetch(url: str, destination: Path, log: LogBus, label: str) -> None:
    log.log("DOWNLOAD", "info", f"{label}: {url}")
    with urllib.request.urlopen(_request(url), timeout=60) as response:
        total = int(response.headers.get("Content-Length") or 0)
        received = 0
        last_bucket = -1
        with open(destination, "wb") as handle:
            while True:
                chunk = response.read(256 * 1024)
                if not chunk:
                    break
                handle.write(chunk)
                received += len(chunk)
                if total:
                    percent = received * 100 // total
                    bucket = percent // 10
                    if bucket != last_bucket:
                        last_bucket = bucket
                        log.log("DOWNLOAD", "info", f"{label}: {percent}%")


def _match_asset(names: list[str], tokens: tuple[str, ...], suffix: str) -> str | None:
    for name in names:
        lowered = name.lower()
        if lowered.endswith(suffix) and any(token in lowered for token in tokens):
            return name
    return None


def _github_asset_url(repo: str, tokens: tuple[str, ...], suffix: str) -> str:
    data = json.loads(_fetch_text(GITHUB_API.format(repo=repo)))
    assets = [
        (str(asset.get("name") or ""), str(asset.get("browser_download_url") or ""))
        for asset in data.get("assets") or []
    ]
    names = [name for name, _ in assets]
    match = _match_asset(names, tokens, suffix)
    if match is None:
        raise RuntimeError(
            f"В последнем релизе {repo} не найден файл ({', '.join(tokens)}) {suffix}. "
            "Доступные файлы: " + ", ".join(names)
        )
    for name, url in assets:
        if name == match and url:
            return url
    raise RuntimeError(f"У файла {match} нет ссылки на скачивание.")


def _latest_version(html: str) -> str | None:
    versions = re.findall(r'href="(\d+\.\d+(?:\.\d+)?)/"', html)
    if not versions:
        return None
    return max(
        versions, key=lambda value: tuple(int(part) for part in value.split("."))
    )


def _find_tor_bundle_name(html: str) -> str | None:
    names = re.findall(
        r'href="(tor-expert-bundle-windows-x86_64-[^"]+\.tar\.gz)"', html
    )
    if not names:
        names = re.findall(r'(tor-expert-bundle-windows[^"<> ]+\.tar\.gz)', html)
    return names[0] if names else None


def _tor_bundle_url() -> str:
    errors: list[str] = []
    for listing in TOR_LISTINGS:
        try:
            html = _fetch_text(listing)
        except Exception as exc:  # noqa: BLE001 - перебираем зеркала
            errors.append(f"{listing}: {exc}")
            continue
        version = _latest_version(html)
        if version is None:
            errors.append(f"{listing}: не найдены версии")
            continue
        page = f"{listing}{version}/"
        try:
            page_html = _fetch_text(page)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{page}: {exc}")
            continue
        name = _find_tor_bundle_name(page_html)
        if name:
            return page + name
        errors.append(f"{page}: не найден архив tor-expert-bundle для Windows")
    raise RuntimeError("Не удалось найти архив Tor. " + "; ".join(errors))


def _find_tar_member(members: list[tarfile.TarInfo], filename: str) -> tarfile.TarInfo | None:
    for member in members:
        if member.isfile() and Path(member.name).name.lower() == filename.lower():
            return member
    return None


def _extract_tar_member(
    archive: tarfile.TarFile, member: tarfile.TarInfo, destination: Path
) -> None:
    source = archive.extractfile(member)
    if source is None:
        raise RuntimeError(f"Не удалось извлечь {member.name}.")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with source, open(destination, "wb") as output:
        shutil.copyfileobj(source, output)


def download_tor(log: LogBus) -> None:
    url = _tor_bundle_url()
    with tempfile.TemporaryDirectory() as temporary:
        archive_path = Path(temporary) / "tor.tar.gz"
        _fetch(url, archive_path, log, "Tor")
        with tarfile.open(archive_path, "r:gz") as archive:
            members = archive.getmembers()
            executable = _find_tar_member(members, "tor.exe")
            if executable is None:
                raise RuntimeError("В архиве Tor не найден tor.exe.")
            _extract_tar_member(archive, executable, BIN_DIR / "tor.exe")
            tor_data = DATA_DIR / "tor"
            for name in ("geoip", "geoip6"):
                member = _find_tar_member(members, name)
                if member is not None:
                    _extract_tar_member(archive, member, tor_data / name)
            exe_dir = str(Path(executable.name).parent)
            for member in members:
                if (
                    member.isfile()
                    and member.name.lower().endswith(".dll")
                    and str(Path(member.name).parent) == exe_dir
                ):
                    _extract_tar_member(
                        archive, member, BIN_DIR / Path(member.name).name
                    )
    log.log("DOWNLOAD", "info", "Tor установлен.")


def download_i2pd(log: LogBus) -> None:
    url = _github_asset_url("PurpleI2P/i2pd", ("win64", "windows"), ".zip")
    with tempfile.TemporaryDirectory() as temporary:
        archive_path = Path(temporary) / "i2pd.zip"
        _fetch(url, archive_path, log, "I2P (i2pd)")
        unpacked = Path(temporary) / "unpacked"
        with zipfile.ZipFile(archive_path) as archive:
            archive.extractall(unpacked)
        executable = next(unpacked.rglob("i2pd.exe"), None)
        if executable is None:
            raise RuntimeError("В архиве i2pd не найден i2pd.exe.")
        for item in executable.parent.iterdir():
            target = BIN_DIR / item.name
            if item.is_dir():
                shutil.copytree(item, target, dirs_exist_ok=True)
            else:
                shutil.copy2(item, target)
    log.log("DOWNLOAD", "info", "I2P (i2pd) установлен.")


def download_dnscrypt(log: LogBus) -> None:
    url = _github_asset_url(
        "DNSCrypt/dnscrypt-proxy", ("win64", "windows"), ".zip"
    )
    with tempfile.TemporaryDirectory() as temporary:
        archive_path = Path(temporary) / "dnscrypt.zip"
        _fetch(url, archive_path, log, "DNSCrypt")
        with zipfile.ZipFile(archive_path) as archive:
            name = next(
                (
                    item
                    for item in archive.namelist()
                    if item.lower().endswith("dnscrypt-proxy.exe")
                ),
                None,
            )
            if name is None:
                raise RuntimeError("В архиве DNSCrypt не найден dnscrypt-proxy.exe.")
            with archive.open(name) as source, open(
                BIN_DIR / "dnscrypt-proxy.exe", "wb"
            ) as output:
                shutil.copyfileobj(source, output)
    log.log("DOWNLOAD", "info", "DNSCrypt установлен.")


def download_byedpi(log: LogBus) -> None:
    url = _github_asset_url(
        "hufrea/byedpi", ("x86_64", "win64", "windows"), ".zip"
    )
    with tempfile.TemporaryDirectory() as temporary:
        archive_path = Path(temporary) / "byedpi.zip"
        _fetch(url, archive_path, log, "ByeDPI")
        with zipfile.ZipFile(archive_path) as archive:
            name = next(
                (
                    item
                    for item in archive.namelist()
                    if item.lower().endswith("ciadpi.exe")
                ),
                None,
            )
            if name is None:
                raise RuntimeError("В архиве ByeDPI не найден ciadpi.exe.")
            with archive.open(name) as source, open(
                BIN_DIR / "ciadpi.exe", "wb"
            ) as output:
                shutil.copyfileobj(source, output)
    log.log("DOWNLOAD", "info", "ByeDPI установлен.")


COMPONENTS = (
    ("Tor", "tor.exe", download_tor),
    ("I2P", "i2pd.exe", download_i2pd),
    ("DNSCrypt", "dnscrypt-proxy.exe", download_dnscrypt),
    ("ByeDPI", "ciadpi.exe", download_byedpi),
)


def download_components(log: LogBus, only_missing: bool = True) -> None:
    for title, exe_name, downloader in COMPONENTS:
        if only_missing and (BIN_DIR / exe_name).is_file():
            log.log("DOWNLOAD", "info", f"{title}: уже установлен, пропускаю.")
            continue
        log.log("DOWNLOAD", "info", f"Загрузка компонента {title}...")
        try:
            downloader(log)
        except Exception as exc:  # noqa: BLE001 - сеть/архивы могут падать по-разному
            log.log("DOWNLOAD", "error", f"{title}: ошибка загрузки: {exc}")
            log.log(
                "DOWNLOAD",
                "warn",
                f"{title}: можно скачать файл вручную с официального сайта "
                "и положить его в папку bin.",
            )
    log.log("DOWNLOAD", "info", "Загрузка компонентов завершена.")
