from __future__ import annotations

import shutil
from pathlib import Path

from .paths import DATA_DIR

TOR_BROWSER_ROOTS = (
    Path.home() / "Desktop" / "Tor Browser",
    Path.home() / "Downloads" / "Tor Browser",
    Path(r"C:\Program Files\Tor Browser"),
    Path(r"C:\Program Files (x86)\Tor Browser"),
)


def _torrc(root: Path) -> Path:
    return root / "Browser" / "TorBrowser" / "Data" / "Tor" / "torrc"


def find_tor_browser() -> Path | None:
    for root in TOR_BROWSER_ROOTS:
        if _torrc(root).is_file():
            return root
    return None


def read_browser_bridges() -> list[str]:
    root = find_tor_browser()
    if root is None:
        return []
    lines: list[str] = []
    for line in _torrc(root).read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("bridge "):
            lines.append(stripped)
    return lines


def ensure_pluggable_transport() -> Path:
    target = DATA_DIR / "pt" / "lyrebird.exe"
    if target.is_file():
        return target
    root = find_tor_browser()
    if root is not None:
        source = (
            root
            / "Browser"
            / "TorBrowser"
            / "Tor"
            / "PluggableTransports"
            / "lyrebird.exe"
        )
        if source.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
            return target
    raise RuntimeError(
        "Не найден lyrebird.exe для мостов Tor. Импортируйте мосты из Tor Browser "
        f"или скопируйте lyrebird.exe в {target.parent}."
    )
