from __future__ import annotations

import subprocess
import threading
from enum import Enum
from pathlib import Path
from typing import Callable

from .logbus import LogBus
from .paths import BIN_DIR


class State(str, Enum):
    STOPPED = "stopped"
    RUNNING = "running"
    ERROR = "error"


class ManagedService:
    """Внешний процесс (tor.exe, i2pd.exe, dnscrypt-proxy.exe) под управлением GUI."""

    def __init__(
        self,
        key: str,
        title: str,
        exe_name: str,
        args_factory: Callable[[], list[str]],
        cwd: Path,
        log: LogBus,
    ) -> None:
        self.key = key
        self.title = title
        self.exe_name = exe_name
        self._args_factory = args_factory
        self._cwd = cwd
        self._log = log
        self._proc: subprocess.Popen[str] | None = None
        self._state = State.STOPPED
        self._lock = threading.Lock()

    @property
    def exe_path(self) -> Path:
        return BIN_DIR / self.exe_name

    @property
    def available(self) -> bool:
        return self.exe_path.is_file()

    @property
    def state(self) -> State:
        proc = self._proc
        if proc is not None:
            code = proc.poll()
            if code is not None and self._state == State.RUNNING:
                self._state = State.STOPPED if code == 0 else State.ERROR
        return self._state

    @property
    def pid(self) -> int | None:
        proc = self._proc
        if proc is not None and proc.poll() is None:
            return proc.pid
        return None

    def start(self) -> bool:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return True
            if not self.available:
                self._log.log(
                    self.key.upper(),
                    "error",
                    f"Не найден файл {self.exe_path}. Скачайте компоненты во вкладке «Настройки».",
                )
                self._state = State.ERROR
                return False
            try:
                args = self._args_factory()
            except Exception as exc:  # noqa: BLE001 - конфиг может упасть на чём угодно
                self._log.log(self.key.upper(), "error", f"Ошибка конфигурации: {exc}")
                self._state = State.ERROR
                return False

            self._cwd.mkdir(parents=True, exist_ok=True)
            command = [str(self.exe_path), *args]
            self._log.log(self.key.upper(), "info", "Запуск: " + " ".join(command))
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            try:
                proc = subprocess.Popen(
                    command,
                    cwd=str(self._cwd),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    creationflags=creationflags,
                )
            except OSError as exc:
                self._log.log(self.key.upper(), "error", f"Не удалось запустить: {exc}")
                self._state = State.ERROR
                return False

            self._proc = proc
            self._state = State.RUNNING
            threading.Thread(
                target=self._pump_output, args=(proc,), daemon=True
            ).start()
            return True

    def _pump_output(self, proc: subprocess.Popen[str]) -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            line = line.rstrip()
            if line:
                self._log.log(self.key.upper(), "service", line)
        code = proc.wait()
        if self._proc is proc:
            was_running = self._state == State.RUNNING
            if was_running:
                self._state = State.STOPPED if code == 0 else State.ERROR
            if code not in (0, None) and was_running:
                self._log.log(
                    self.key.upper(), "error", f"Процесс завершился с кодом {code}."
                )
            elif code in (0, None):
                self._log.log(self.key.upper(), "info", "Процесс остановлен.")
            self._proc = None

    def stop(self, timeout: float = 5.0) -> None:
        with self._lock:
            proc = self._proc
            if proc is None or proc.poll() is not None:
                self._state = State.STOPPED
                self._proc = None
                return
            self._log.log(self.key.upper(), "info", "Остановка...")
            self._state = State.STOPPED
            try:
                proc.terminate()
                try:
                    proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=timeout)
            except OSError as exc:
                self._log.log(self.key.upper(), "warn", f"Не удалось остановить: {exc}")
            if self._proc is proc:
                self._proc = None
            self._state = State.STOPPED
