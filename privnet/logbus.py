from __future__ import annotations

import queue
import threading
from collections import deque
from datetime import datetime
from pathlib import Path

LogEntry = tuple[str, str, str, str]


class LogBus:
    """Потокобезопасный журнал: очередь для GUI + история для файла."""

    def __init__(self, maxlen: int = 5000) -> None:
        self._queue: "queue.Queue[LogEntry]" = queue.Queue()
        self._history: deque[LogEntry] = deque(maxlen=maxlen)
        self._lock = threading.Lock()
        self._file = None

    def attach_file(self, path: Path) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._file = open(path, "a", encoding="utf-8")
        except OSError:
            self._file = None

    def log(self, source: str, level: str, message: str) -> None:
        now = datetime.now()
        entry: LogEntry = (now.strftime("%H:%M:%S"), source, level, message)
        with self._lock:
            self._history.append(entry)
            if self._file is not None:
                try:
                    self._file.write(
                        f"{now.isoformat(timespec='seconds')} [{source}] {message}\n"
                    )
                    self._file.flush()
                except OSError:
                    pass
        self._queue.put(entry)

    def drain(self) -> list[LogEntry]:
        entries: list[LogEntry] = []
        while True:
            try:
                entries.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return entries

    def history(self) -> list[LogEntry]:
        with self._lock:
            return list(self._history)

    def close(self) -> None:
        with self._lock:
            if self._file is not None:
                try:
                    self._file.close()
                finally:
                    self._file = None
