from __future__ import annotations

import ctypes
import os
import queue
import re
import threading
import webbrowser
import tkinter as tk
from tkinter import messagebox, ttk

from . import __version__
from .autostart import is_autostart_enabled, set_autostart
from .bridges import read_browser_bridges
from .conflicts import (
    ConflictReport,
    find_free_port,
    is_port_free,
    port_owner,
    scan_conflicts,
)
from .downloads import download_components
from .logbus import LogBus
from .modules import build_services
from .paths import BIN_DIR, DATA_DIR, DNS_BACKUP_FILE, LOG_DIR, PROXY_BACKUP_FILE, ensure_dirs
from .services import State
from .settings import PROXY_TARGETS, Settings
from .tray import TrayIcon
from .winnet import (
    enable_system_dns,
    enable_system_proxy,
    is_admin,
    open_path,
    read_proxy,
    restart_as_admin,
    restore_system_dns,
    restore_system_proxy,
)

COLORS = {
    "bg": "#101317",
    "panel": "#181c22",
    "panel2": "#1f242c",
    "border": "#2a303a",
    "text": "#e7eaf0",
    "muted": "#8b93a1",
    "accent": "#4f8cff",
    "green": "#2ecc71",
    "red": "#ff5c5c",
    "amber": "#f5b942",
}

SERVICE_INFO = {
    "tor": {
        "title": "Tor",
        "desc": "Анонимная сеть и SOCKS/HTTP-прокси для приложений.",
    },
    "i2p": {
        "title": "I2P",
        "desc": "Децентрализованная приватная сеть с собственной веб-консолью.",
    },
    "dnscrypt": {
        "title": "DNSCrypt",
        "desc": "Шифрованный DNS-резолвер для всей системы.",
    },
    "dpi": {
        "title": "ByeDPI",
        "desc": "Обход DPI: локальный SOCKS-прокси для прямых соединений.",
    },
}


class App:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.settings = Settings.load()
        self.log = LogBus()
        self.log.attach_file(LOG_DIR / "privnet.log")
        self.services = build_services(self.settings, self.log)
        self._download_thread: threading.Thread | None = None
        self._conflict_thread: threading.Thread | None = None
        self._conflict_report: ConflictReport | None = None
        self._conflict_rendered = True
        self._closing = False
        self._tor_progress: int | None = None
        self._tor_problem = False
        self._tor_hint_shown = False
        self.tray: TrayIcon | None = None
        self.cards: dict[str, dict[str, ttk.Widget]] = {}
        self.comp_labels: dict[str, ttk.Label] = {}

        self._build_style()
        self._build_ui()
        self._init_tray()
        if PROXY_BACKUP_FILE.exists() or DNS_BACKUP_FILE.exists():
            self.log.log(
                "NET",
                "warn",
                "Обнаружены сохранённые настройки сети от предыдущего запуска. "
                "Нажмите «Восстановить сеть» на главной странице.",
            )
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(400, self._poll)
        self.root.after(600, self._start_conflict_scan)

    def _init_tray(self) -> None:
        if os.name != "nt":
            return
        try:
            tray = TrayIcon()
            if tray.start():
                self.tray = tray
                self.log.log("TRAY", "info", "Иконка в трее активна.")
            else:
                self.log.log(
                    "TRAY", "warn", f"Трей недоступен: {tray.error or 'неизвестная ошибка'}"
                )
        except Exception as exc:  # noqa: BLE001 - трей не должен ронять приложение
            self.log.log("TRAY", "warn", f"Трей недоступен: {exc}")

    # ------------------------------------------------------------------
    # Стили
    # ------------------------------------------------------------------

    def _build_style(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        c = COLORS
        base_font = ("Segoe UI", 10)
        style.configure(".", background=c["bg"], foreground=c["text"], font=base_font)
        style.configure("TFrame", background=c["bg"])
        style.configure("Card.TFrame", background=c["panel"])
        style.configure("TLabel", background=c["bg"], foreground=c["text"])
        style.configure("Card.TLabel", background=c["panel"], foreground=c["text"])
        style.configure("Muted.TLabel", background=c["bg"], foreground=c["muted"])
        style.configure(
            "CardMuted.TLabel", background=c["panel"], foreground=c["muted"]
        )
        style.configure(
            "Title.TLabel", font=("Segoe UI Semibold", 20), background=c["bg"]
        )
        style.configure(
            "Subtitle.TLabel", font=("Segoe UI", 10), foreground=c["muted"]
        )
        style.configure("TNotebook", background=c["bg"], borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background=c["panel"],
            foreground=c["muted"],
            padding=(18, 9),
            borderwidth=0,
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", c["panel2"])],
            foreground=[("selected", c["text"])],
        )
        style.configure(
            "Accent.TButton",
            background=c["accent"],
            foreground="#ffffff",
            borderwidth=0,
            padding=(18, 9),
            font=("Segoe UI Semibold", 10),
        )
        style.map(
            "Accent.TButton",
            background=[("active", "#3f78e6"), ("disabled", "#2b3444")],
        )
        style.configure(
            "Danger.TButton",
            background=c["red"],
            foreground="#ffffff",
            borderwidth=0,
            padding=(18, 9),
            font=("Segoe UI Semibold", 10),
        )
        style.map("Danger.TButton", background=[("active", "#e04c4c")])
        style.configure(
            "Ghost.TButton",
            background=c["panel2"],
            foreground=c["text"],
            borderwidth=0,
            padding=(12, 6),
        )
        style.map("Ghost.TButton", background=[("active", c["border"])])
        style.configure(
            "Card.TButton",
            background=c["panel2"],
            foreground=c["text"],
            borderwidth=0,
            padding=(10, 6),
        )
        style.map("Card.TButton", background=[("active", c["border"])])
        style.configure(
            "TCheckbutton", background=c["panel"], foreground=c["text"]
        )
        style.map(
            "TCheckbutton",
            background=[("active", c["panel"])],
            foreground=[("disabled", c["muted"])],
        )
        style.configure(
            "TCombobox",
            fieldbackground=c["panel2"],
            background=c["panel2"],
            foreground=c["text"],
            arrowcolor=c["text"],
            borderwidth=0,
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", c["panel2"])],
            foreground=[("readonly", c["text"])],
        )
        style.configure(
            "TEntry",
            fieldbackground=c["panel2"],
            foreground=c["text"],
            insertcolor=c["text"],
            bordercolor=c["border"],
        )
        style.configure(
            "TScrollbar", background=c["panel2"], troughcolor=c["bg"], borderwidth=0
        )
        self.root.option_add("*TCombobox*Listbox.background", c["panel2"])
        self.root.option_add("*TCombobox*Listbox.foreground", c["text"])
        self.root.option_add("*TCombobox*Listbox.selectBackground", c["accent"])

    # ------------------------------------------------------------------
    # Построение интерфейса
    # ------------------------------------------------------------------

    def _build_ui(self) -> None:
        root = self.root
        root.title("PrivNet")
        root.geometry("1060x700")
        root.minsize(920, 620)
        root.configure(bg=COLORS["bg"])

        header = ttk.Frame(root, padding=(20, 16, 20, 8))
        header.pack(fill="x")
        left = ttk.Frame(header)
        left.pack(side="left")
        ttk.Label(left, text="PrivNet", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            left, text="Tor · I2P · DNSCrypt для Windows", style="Subtitle.TLabel"
        ).pack(anchor="w")
        right = ttk.Frame(header)
        right.pack(side="right")
        self.connect_btn = ttk.Button(
            right,
            text="Подключить",
            style="Accent.TButton",
            command=self._toggle_connection,
        )
        self.connect_btn.pack(side="right")
        ttk.Button(
            right, text="Паника", style="Ghost.TButton", command=self._panic
        ).pack(side="right", padx=(0, 8))

        footer = ttk.Frame(root, padding=(20, 8))
        footer.pack(fill="x", side="bottom")
        admin_text = (
            "Права: администратор"
            if is_admin()
            else "Права: пользователь (системный DNS недоступен)"
        )
        ttk.Label(footer, text=admin_text, style="Muted.TLabel").pack(side="left")
        ttk.Label(footer, text=str(DATA_DIR), style="Muted.TLabel").pack(
            side="left", padx=16
        )
        ttk.Label(footer, text=f"v{__version__}", style="Muted.TLabel").pack(
            side="right"
        )

        self.notebook = ttk.Notebook(root)
        self.notebook.pack(fill="both", expand=True, padx=20, pady=(8, 0))
        self.home_tab = ttk.Frame(self.notebook, padding=16)
        self.conflicts_tab = ttk.Frame(self.notebook, padding=16)
        self.log_tab = ttk.Frame(self.notebook, padding=16)
        self.settings_tab = ttk.Frame(self.notebook, padding=16)
        self.notebook.add(self.home_tab, text="Главная")
        self.notebook.add(self.conflicts_tab, text="Совместимость")
        self.notebook.add(self.log_tab, text="Журнал")
        self.notebook.add(self.settings_tab, text="Настройки")

        self._build_home()
        self._build_conflicts()
        self._build_log()
        self._build_settings()

    def _build_home(self) -> None:
        cards = ttk.Frame(self.home_tab)
        cards.pack(fill="x")
        for index, key in enumerate(("tor", "i2p", "dnscrypt", "dpi")):
            cards.columnconfigure(index, weight=1)
            card = ttk.Frame(cards, style="Card.TFrame", padding=14)
            card.grid(
                row=0, column=index, sticky="nsew", padx=(0 if index == 0 else 8, 0)
            )
            self._build_card(card, key)

        integration = ttk.Frame(self.home_tab, style="Card.TFrame", padding=14)
        integration.pack(fill="x", pady=(12, 0))
        ttk.Label(
            integration,
            text="Сетевая интеграция",
            style="Card.TLabel",
            font=("Segoe UI Semibold", 13),
        ).pack(anchor="w")

        proxy_row = ttk.Frame(integration, style="Card.TFrame")
        proxy_row.pack(fill="x", pady=(10, 0))
        self.proxy_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            proxy_row,
            text="Системный прокси",
            variable=self.proxy_var,
            command=self._on_proxy_toggle,
        ).pack(side="left")
        self.proxy_combo = ttk.Combobox(
            proxy_row,
            values=list(PROXY_TARGETS.values()),
            state="readonly",
            width=18,
        )
        self.proxy_combo.set(PROXY_TARGETS[self.settings.proxy_target])
        self.proxy_combo.pack(side="left", padx=(10, 0))
        self.proxy_combo.bind("<<ComboboxSelected>>", self._on_proxy_target_changed)

        dns_row = ttk.Frame(integration, style="Card.TFrame")
        dns_row.pack(fill="x", pady=(10, 0))
        self.dns_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            dns_row,
            text="Системный DNS → DNSCrypt (127.0.0.1)",
            variable=self.dns_var,
            command=self._on_dns_toggle,
        ).pack(side="left")
        ttk.Button(
            dns_row,
            text="Восстановить сеть",
            style="Ghost.TButton",
            command=lambda: self._restore_network(silent=False),
        ).pack(side="right")

        self.net_status = ttk.Label(
            integration,
            text="Прокси: системный · DNS: системный",
            style="CardMuted.TLabel",
        )
        self.net_status.pack(anchor="w", pady=(10, 0))

        admin_row = ttk.Frame(integration, style="Card.TFrame")
        admin_row.pack(fill="x", pady=(6, 0))
        if is_admin():
            ttk.Label(
                admin_row,
                text="Права администратора: есть (изменение DNS доступно)",
                style="CardMuted.TLabel",
            ).pack(side="left")
        else:
            ttk.Label(
                admin_row,
                text="Для изменения системного DNS запустите приложение от имени администратора.",
                style="CardMuted.TLabel",
            ).pack(side="left")
            ttk.Button(
                admin_row,
                text="Перезапустить от имени администратора",
                style="Ghost.TButton",
                command=self._restart_admin,
            ).pack(side="right")

    def _build_card(self, parent: ttk.Frame, key: str) -> None:
        info = SERVICE_INFO[key]
        head = ttk.Frame(parent, style="Card.TFrame")
        head.pack(fill="x")
        dot = ttk.Label(
            head, text="●", style="Card.TLabel", font=("Segoe UI", 12)
        )
        dot.pack(side="left")
        ttk.Label(
            head,
            text=info["title"],
            style="Card.TLabel",
            font=("Segoe UI Semibold", 13),
        ).pack(side="left", padx=(6, 0))
        ttk.Label(
            parent,
            text=info["desc"],
            style="CardMuted.TLabel",
            wraplength=200,
            justify="left",
        ).pack(anchor="w", pady=(8, 0))
        ports = ttk.Label(parent, text="", style="CardMuted.TLabel")
        ports.pack(anchor="w", pady=(8, 0))
        status = ttk.Label(parent, text="Остановлен", style="CardMuted.TLabel")
        status.pack(anchor="w", pady=(4, 10))
        button = ttk.Button(
            parent,
            text="Запустить",
            style="Card.TButton",
            command=lambda: self._toggle_service(key),
        )
        button.pack(fill="x")
        if key == "i2p":
            ttk.Button(
                parent,
                text="Веб-консоль I2P",
                style="Card.TButton",
                command=lambda: webbrowser.open(
                    f"http://127.0.0.1:{self.settings.i2p_console_port}"
                ),
            ).pack(fill="x", pady=(6, 0))
        self.cards[key] = {
            "dot": dot,
            "status": status,
            "btn": button,
            "ports": ports,
        }

    def _build_conflicts(self) -> None:
        toolbar = ttk.Frame(self.conflicts_tab)
        toolbar.pack(fill="x", pady=(0, 8))
        ttk.Button(
            toolbar,
            text="Проверить снова",
            style="Accent.TButton",
            command=self._start_conflict_scan,
        ).pack(side="left")
        ttk.Button(
            toolbar,
            text="Автоподбор свободных портов",
            style="Ghost.TButton",
            command=self._autopick_ports,
        ).pack(side="left", padx=(8, 0))
        self.conflict_status = ttk.Label(
            toolbar, text="Проверка...", style="Muted.TLabel"
        )
        self.conflict_status.pack(side="left", padx=12)

        note = ttk.Label(
            self.conflicts_tab,
            text=(
                "PrivNet проверяет занятость своих портов и ищет работающие VPN, "
                "прокси и программы обхода DPI. Он не останавливает чужие программы "
                "и сохраняет их сетевые настройки перед изменением."
            ),
            style="Muted.TLabel",
            wraplength=900,
            justify="left",
        )
        note.pack(side="bottom", fill="x", pady=(8, 0))

        wrapper = ttk.Frame(self.conflicts_tab)
        wrapper.pack(fill="both", expand=True)
        self.conflict_text = tk.Text(
            wrapper,
            bg="#0b0e12",
            fg=COLORS["text"],
            insertbackground=COLORS["text"],
            relief="flat",
            wrap="word",
            font=("Consolas", 9),
            padx=10,
            pady=8,
            state="disabled",
        )
        scrollbar = ttk.Scrollbar(
            wrapper, orient="vertical", command=self.conflict_text.yview
        )
        self.conflict_text.configure(yscrollcommand=scrollbar.set)
        self.conflict_text.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        self._add_text_actions(self.conflict_text)

    def _start_conflict_scan(self) -> None:
        if self._conflict_thread is not None and self._conflict_thread.is_alive():
            return
        self.conflict_status.configure(text="Проверка портов и запущенных программ...")
        excluded = {
            service.pid for service in self.services.values() if service.pid is not None
        }
        settings = self.settings

        def worker() -> None:
            try:
                report = scan_conflicts(settings, exclude_pids=excluded)
            except Exception as exc:  # noqa: BLE001 - диагностика не должна падать
                self.log.log("SCAN", "error", f"Ошибка диагностики: {exc}")
                return
            self._conflict_report = report
            self._conflict_rendered = False

        self._conflict_thread = threading.Thread(target=worker, daemon=True)
        self._conflict_thread.start()

    def _render_conflicts(self, report: ConflictReport) -> None:
        self._conflict_rendered = True
        self.conflict_text.configure(state="normal")
        self.conflict_text.delete("1.0", "end")
        self.conflict_text.insert("1.0", report.as_text())
        self.conflict_text.configure(state="disabled")
        busy = len(report.busy_ports())
        tools = len(report.tools)
        self.conflict_status.configure(
            text=f"Занятых портов: {busy} · Других сетевых программ: {tools}"
        )
        self.log.log(
            "SCAN",
            "warn" if busy or tools else "info",
            f"Диагностика совместимости: занятых портов {busy}, сетевых программ {tools}.",
        )

    def _autopick_ports(self) -> None:
        changed: list[str] = []
        for attribute, variable in self.port_vars.items():
            if attribute == "dnscrypt_port":
                continue
            raw = variable.get().strip()
            current = int(raw) if raw.isdigit() else getattr(self.settings, attribute)
            if is_port_free(current):
                continue
            free = find_free_port(current + 1)
            if free is None:
                continue
            variable.set(str(free))
            setattr(self.settings, attribute, free)
            changed.append(f"{attribute}: {current} → {free}")
        self.settings.save()
        if changed:
            self.log.log("SCAN", "info", "Автоподбор портов: " + "; ".join(changed))
        else:
            self.log.log("SCAN", "info", "Автоподбор: менять нечего, все порты свободны.")
        if not is_port_free(self.settings.dnscrypt_port):
            self.log.log(
                "SCAN",
                "warn",
                f"Порт DNSCrypt {self.settings.dnscrypt_port} занят: системный DNS "
                "не будет работать, пока порт 53 занят.",
            )
        self._start_conflict_scan()

    def _build_log(self) -> None:
        toolbar = ttk.Frame(self.log_tab)
        toolbar.pack(fill="x", pady=(0, 8))
        ttk.Button(
            toolbar, text="Очистить", style="Ghost.TButton", command=self._clear_log
        ).pack(side="left")
        ttk.Button(
            toolbar,
            text="Копировать всё",
            style="Ghost.TButton",
            command=lambda: self._copy_all(self.log_text),
        ).pack(side="left", padx=(8, 0))
        ttk.Button(
            toolbar,
            text="Открыть папку журналов",
            style="Ghost.TButton",
            command=lambda: open_path(LOG_DIR),
        ).pack(side="left", padx=(8, 0))
        ttk.Label(
            toolbar,
            text="Вывод Tor, I2P и DNSCrypt в реальном времени",
            style="Muted.TLabel",
        ).pack(side="left", padx=12)

        wrapper = ttk.Frame(self.log_tab)
        wrapper.pack(fill="both", expand=True)
        self.log_text = tk.Text(
            wrapper,
            bg="#0b0e12",
            fg=COLORS["text"],
            insertbackground=COLORS["text"],
            relief="flat",
            wrap="word",
            font=("Consolas", 9),
            padx=10,
            pady=8,
            state="disabled",
        )
        scrollbar = ttk.Scrollbar(
            wrapper, orient="vertical", command=self.log_text.yview
        )
        self.log_text.configure(yscrollcommand=scrollbar.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        self.log_text.tag_configure("time", foreground=COLORS["muted"])
        self.log_text.tag_configure("source", foreground=COLORS["accent"])
        self.log_text.tag_configure("service", foreground=COLORS["text"])
        self.log_text.tag_configure("info", foreground="#9bd1a8")
        self.log_text.tag_configure("warn", foreground=COLORS["amber"])
        self.log_text.tag_configure("error", foreground=COLORS["red"])
        self.log_text.tag_configure("download", foreground="#7fd4ff")
        self._add_text_actions(self.log_text)

    def _build_settings(self) -> None:
        canvas = tk.Canvas(
            self.settings_tab, bg=COLORS["bg"], highlightthickness=0, bd=0
        )
        scrollbar = ttk.Scrollbar(
            self.settings_tab, orient="vertical", command=canvas.yview
        )
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        container = ttk.Frame(canvas)
        window = canvas.create_window((0, 0), window=container, anchor="nw")
        container.bind(
            "<Configure>",
            lambda _event: canvas.configure(scrollregion=canvas.bbox("all")),
        )
        canvas.bind(
            "<Configure>",
            lambda event: canvas.itemconfigure(window, width=event.width),
        )

        def on_wheel(event: tk.Event) -> None:
            canvas.yview_scroll(-int(event.delta / 120), "units")

        canvas.bind(
            "<Enter>", lambda _event: canvas.bind_all("<MouseWheel>", on_wheel)
        )
        canvas.bind("<Leave>", lambda _event: canvas.unbind_all("<MouseWheel>"))

        ports_card = ttk.Frame(container, style="Card.TFrame", padding=14)
        ports_card.pack(fill="x")
        ttk.Label(
            ports_card,
            text="Порты",
            style="Card.TLabel",
            font=("Segoe UI Semibold", 13),
        ).grid(row=0, column=0, columnspan=4, sticky="w")

        self.port_vars: dict[str, tk.StringVar] = {}
        fields = (
            ("tor_socks_port", "Tor SOCKS"),
            ("tor_http_port", "Tor HTTP"),
            ("tor_control_port", "Tor Control"),
            ("i2p_http_port", "I2P HTTP"),
            ("i2p_socks_port", "I2P SOCKS"),
            ("i2p_console_port", "I2P консоль"),
            ("dnscrypt_port", "DNSCrypt (53 для системного DNS)"),
        )
        for index, (attribute, label) in enumerate(fields):
            row = 1 + index // 2
            column = (index % 2) * 2
            ttk.Label(
                ports_card, text=label, style="CardMuted.TLabel"
            ).grid(row=row, column=column, sticky="w", padx=(0, 8), pady=4)
            variable = tk.StringVar(value=str(getattr(self.settings, attribute)))
            ttk.Entry(ports_card, textvariable=variable, width=8).grid(
                row=row, column=column + 1, sticky="w", padx=(0, 24), pady=4
            )
            self.port_vars[attribute] = variable
        save_row = 1 + (len(fields) + 1) // 2
        ttk.Button(
            ports_card,
            text="Сохранить",
            style="Accent.TButton",
            command=self._save_settings,
        ).grid(row=save_row, column=0, columnspan=2, sticky="w", pady=(10, 0))

        bridges_card = ttk.Frame(container, style="Card.TFrame", padding=14)
        bridges_card.pack(fill="x", pady=(12, 0))
        ttk.Label(
            bridges_card,
            text="Мосты Tor",
            style="Card.TLabel",
            font=("Segoe UI Semibold", 13),
        ).pack(anchor="w")
        ttk.Label(
            bridges_card,
            text=(
                "Нужны, если Tor не подключается напрямую (например, при блокировках). "
                "Snowflake обычно работает без заявки. Строки можно взять из Tor Browser."
            ),
            style="CardMuted.TLabel",
            wraplength=780,
            justify="left",
        ).pack(anchor="w", pady=(4, 8))
        self.bridges_text = tk.Text(
            bridges_card,
            height=4,
            bg="#0b0e12",
            fg=COLORS["text"],
            insertbackground=COLORS["text"],
            relief="flat",
            wrap="none",
            font=("Consolas", 8),
            padx=8,
            pady=6,
        )
        self.bridges_text.pack(fill="x")
        self.bridges_text.insert("1.0", self.settings.tor_bridges)
        bridge_buttons = ttk.Frame(bridges_card, style="Card.TFrame")
        bridge_buttons.pack(fill="x", pady=(8, 0))
        ttk.Button(
            bridge_buttons,
            text="Взять мосты из Tor Browser",
            style="Ghost.TButton",
            command=self._import_bridges,
        ).pack(side="left")
        ttk.Button(
            bridge_buttons,
            text="Очистить",
            style="Ghost.TButton",
            command=self._clear_bridges,
        ).pack(side="left", padx=(8, 0))
        ttk.Label(
            bridges_card,
            text="После сохранения перезапустите Tor.",
            style="CardMuted.TLabel",
        ).pack(anchor="w", pady=(8, 0))

        components = ttk.Frame(container, style="Card.TFrame", padding=14)
        components.pack(fill="x", pady=(12, 0))
        ttk.Label(
            components,
            text="Компоненты",
            style="Card.TLabel",
            font=("Segoe UI Semibold", 13),
        ).pack(anchor="w")
        for key in ("tor", "i2p", "dnscrypt", "dpi"):
            row = ttk.Frame(components, style="Card.TFrame")
            row.pack(fill="x", pady=(6, 0))
            ttk.Label(
                row,
                text=SERVICE_INFO[key]["title"],
                style="Card.TLabel",
                width=10,
            ).pack(side="left")
            label = ttk.Label(row, text="", style="CardMuted.TLabel")
            label.pack(side="left")
            self.comp_labels[key] = label

        buttons = ttk.Frame(components, style="Card.TFrame")
        buttons.pack(fill="x", pady=(10, 0))
        self.download_btn = ttk.Button(
            buttons,
            text="Скачать недостающие компоненты",
            style="Accent.TButton",
            command=self._start_download,
        )
        self.download_btn.pack(side="left")
        ttk.Button(
            buttons,
            text="Открыть папку данных",
            style="Ghost.TButton",
            command=lambda: open_path(DATA_DIR),
        ).pack(side="left", padx=(8, 0))
        ttk.Button(
            buttons,
            text="Открыть папку bin",
            style="Ghost.TButton",
            command=lambda: open_path(BIN_DIR),
        ).pack(side="left", padx=(8, 0))
        ttk.Label(
            components,
            text=(
                "Бинарники скачиваются с официальных источников: torproject.org, "
                "github.com/PurpleI2P/i2pd, github.com/DNSCrypt/dnscrypt-proxy. "
                "Изменения портов применяются после перезапуска служб."
            ),
            style="CardMuted.TLabel",
            wraplength=780,
            justify="left",
        ).pack(anchor="w", pady=(10, 0))

        behaviour = ttk.Frame(container, style="Card.TFrame", padding=14)
        behaviour.pack(fill="x", pady=(12, 0))
        ttk.Label(
            behaviour,
            text="Поведение",
            style="Card.TLabel",
            font=("Segoe UI Semibold", 13),
        ).pack(anchor="w")
        self.autostart_var = tk.BooleanVar(value=is_autostart_enabled())
        ttk.Checkbutton(
            behaviour,
            text="Запускать PrivNet при входе в Windows",
            variable=self.autostart_var,
        ).pack(anchor="w", pady=(8, 0))
        self.tray_close_var = tk.BooleanVar(value=self.settings.close_to_tray)
        ttk.Checkbutton(
            behaviour,
            text="Сворачивать в трей при закрытии окна",
            variable=self.tray_close_var,
        ).pack(anchor="w", pady=(6, 0))

    # ------------------------------------------------------------------
    # Действия
    # ------------------------------------------------------------------

    def _port_text(self, key: str) -> str:
        s = self.settings
        if key == "tor":
            bridges = " · мосты" if s.tor_bridges.strip() else ""
            return f"SOCKS {s.tor_socks_port} · HTTP {s.tor_http_port}{bridges}"
        if key == "i2p":
            return (
                f"HTTP {s.i2p_http_port} · SOCKS {s.i2p_socks_port} · "
                f"Консоль {s.i2p_console_port}"
            )
        if key == "dpi":
            return f"SOCKS 127.0.0.1:{s.byedpi_port}"
        return f"127.0.0.1:{s.dnscrypt_port}"

    def _import_bridges(self) -> None:
        lines = read_browser_bridges()
        if not lines:
            messagebox.showinfo(
                "PrivNet",
                "В Tor Browser не найдены настроенные мосты. Настройте их там "
                "или вставьте строки «Bridge ...» вручную.",
            )
            return
        self.bridges_text.delete("1.0", "end")
        self.bridges_text.insert("1.0", "\n".join(lines))
        self.log.log("APP", "info", f"Импортировано мостов Tor: {len(lines)}.")

    def _clear_bridges(self) -> None:
        self.bridges_text.delete("1.0", "end")

    def _service_ports(self, key: str) -> list[tuple[str, int]]:
        s = self.settings
        if key == "tor":
            return [
                ("Tor SOCKS", s.tor_socks_port),
                ("Tor HTTP", s.tor_http_port),
                ("Tor Control", s.tor_control_port),
            ]
        if key == "i2p":
            return [
                ("I2P HTTP", s.i2p_http_port),
                ("I2P SOCKS", s.i2p_socks_port),
                ("I2P консоль", s.i2p_console_port),
            ]
        if key == "dpi":
            return [("ByeDPI SOCKS", s.byedpi_port)]
        return [("DNSCrypt DNS", s.dnscrypt_port)]

    def _busy_ports(self, key: str) -> list[str]:
        busy: list[str] = []
        for label, port in self._service_ports(key):
            if not is_port_free(port):
                busy.append(f"{label} ({port}) — {port_owner(port)}")
        return busy

    def _reset_tor_progress(self) -> None:
        self._tor_progress = None
        self._tor_problem = False
        self._tor_hint_shown = False

    def _toggle_service(self, key: str) -> None:
        service = self.services[key]
        if not service.available:
            self.notebook.select(self.settings_tab)
            messagebox.showinfo(
                "PrivNet",
                f"Компонент {service.title} не установлен. Скачайте его во вкладке «Настройки».",
            )
            return
        if service.state == State.RUNNING:
            threading.Thread(target=service.stop, daemon=True).start()
        else:
            busy = self._busy_ports(key)
            if busy:
                messagebox.showwarning(
                    "PrivNet",
                    "Служба не будет запущена: порты заняты.\n\n"
                    + "\n".join(busy)
                    + "\n\nОсвободите порты или измените их в настройках.",
                )
                return
            if key == "tor":
                self._reset_tor_progress()
            threading.Thread(target=service.start, daemon=True).start()

    def _toggle_connection(self) -> None:
        if any(service.state == State.RUNNING for service in self.services.values()):
            self._disconnect()
        else:
            self._connect()

    def _connect(self) -> None:
        to_start: list[str] = []
        for key in ("dnscrypt", "dpi", "tor", "i2p"):
            service = self.services[key]
            if service.state == State.RUNNING:
                continue
            if not service.available:
                self.log.log(
                    key.upper(), "warn", f"Компонент {service.title} не установлен."
                )
                continue
            busy = self._busy_ports(key)
            if busy:
                self.log.log(
                    key.upper(),
                    "warn",
                    "Пропускаю запуск, порты заняты: " + "; ".join(busy),
                )
                continue
            to_start.append(key)
        if not to_start:
            self.log.log(
                "APP",
                "warn",
                "Нечего запускать: службы уже работают или их порты заняты.",
            )
            return
        if "tor" in to_start:
            self._reset_tor_progress()

        def worker() -> None:
            for key in to_start:
                self.services[key].start()

        threading.Thread(target=worker, daemon=True).start()

    def _disconnect(self) -> None:
        self._restore_network(silent=True)

        def worker() -> None:
            for key in ("i2p", "tor", "dpi", "dnscrypt"):
                self.services[key].stop()

        threading.Thread(target=worker, daemon=True).start()

    def _proxy_key(self) -> str:
        label = self.proxy_combo.get()
        for key, value in PROXY_TARGETS.items():
            if value == label:
                return key
        return self.settings.proxy_target

    def _on_proxy_target_changed(self, _event: object = None) -> None:
        self.settings.proxy_target = self._proxy_key()
        self.settings.save()
        if self.proxy_var.get():
            server = self.settings.proxy_server()
            if server:
                try:
                    enable_system_proxy(server)
                except OSError as exc:
                    messagebox.showerror("PrivNet", str(exc))
                    return
                self.net_status.configure(text=f"Прокси: {server}")

    def _confirm_network_change(self, action: str) -> bool:
        report = self._conflict_report
        if report is None or not report.tools:
            return True
        names = ", ".join(tool.name for tool in report.tools)
        return messagebox.askyesno(
            "PrivNet",
            f"Обнаружены другие сетевые программы: {names}.\n\n"
            f"{action} может конфликтовать с ними: они тоже могут менять "
            "системный прокси или DNS. PrivNet сохранит текущие настройки и "
            "восстановит их при отключении, но другая программа может изменить "
            "их раньше.\n\nПродолжить?",
        )

    def _on_proxy_toggle(self) -> None:
        if self.proxy_var.get():
            target = self._proxy_key()
            self.settings.proxy_target = target
            self.settings.save()
            needed = {
                "tor-socks": "tor",
                "tor-http": "tor",
                "i2p-http": "i2p",
                "byedpi-socks": "dpi",
            }[target]
            if self.services[needed].state != State.RUNNING:
                messagebox.showwarning(
                    "PrivNet", f"Сначала запустите {self.services[needed].title}."
                )
                self.proxy_var.set(False)
                return
            server = self.settings.proxy_server()
            if not server:
                self.proxy_var.set(False)
                return
            if (
                target.startswith("tor")
                and self._tor_progress is not None
                and self._tor_progress < 100
            ):
                if not messagebox.askyesno(
                    "PrivNet",
                    f"Tor ещё не подключён (готовность {self._tor_progress}%). "
                    "Системный прокси на Tor лишит браузер интернета.\n\n"
                    "Включить всё равно?",
                ):
                    self.proxy_var.set(False)
                    return
            current = read_proxy()
            if (
                current["enabled"]
                and current["server"]
                and current["server"] != server
            ):
                if not messagebox.askyesno(
                    "PrivNet",
                    "Системный прокси уже включён другой программой:\n"
                    f"{current['server']}\n\n"
                    "PrivNet сохранит эти настройки и восстановит их после "
                    "отключения. Продолжить?",
                ):
                    self.proxy_var.set(False)
                    return
            if not self._confirm_network_change("Включение системного прокси"):
                self.proxy_var.set(False)
                return
            try:
                enable_system_proxy(server)
            except OSError as exc:
                messagebox.showerror("PrivNet", str(exc))
                self.proxy_var.set(False)
                return
            self.log.log("NET", "info", f"Системный прокси включён: {server}")
            self.net_status.configure(text=f"Прокси: {server}")
        else:
            try:
                message = restore_system_proxy()
            except OSError as exc:
                messagebox.showerror("PrivNet", str(exc))
                return
            self.log.log("NET", "info", message)
            self.net_status.configure(text="Прокси: системный")

    def _on_dns_toggle(self) -> None:
        if self.dns_var.get():
            if not is_admin():
                messagebox.showwarning(
                    "PrivNet", "Для изменения системного DNS нужны права администратора."
                )
                self.dns_var.set(False)
                return
            if self.services["dnscrypt"].state != State.RUNNING:
                messagebox.showwarning("PrivNet", "Сначала запустите DNSCrypt.")
                self.dns_var.set(False)
                return
            if self.settings.dnscrypt_port != 53:
                messagebox.showwarning(
                    "PrivNet",
                    "Windows не поддерживает DNS на нестандартном порту. "
                    "Установите порт DNSCrypt 53 в настройках.",
                )
                self.dns_var.set(False)
                return
            if not self._confirm_network_change("Смена системного DNS"):
                self.dns_var.set(False)
                return
            ok, message = enable_system_dns()
            self.log.log("NET", "info" if ok else "error", message)
            if not ok:
                messagebox.showerror("PrivNet", message)
                self.dns_var.set(False)
            else:
                self.net_status.configure(text="DNS: 127.0.0.1 (DNSCrypt)")
        else:
            ok, message = restore_system_dns()
            self.log.log("NET", "info" if ok else "error", message)
            if not ok:
                messagebox.showerror("PrivNet", message)
            else:
                self.net_status.configure(text="DNS: системный")

    def _restore_network(self, silent: bool = False) -> None:
        errors: list[str] = []
        try:
            message = restore_system_proxy()
            self.log.log("NET", "info", message)
            self.proxy_var.set(False)
        except OSError as exc:
            errors.append(str(exc))
        ok, message = restore_system_dns()
        self.log.log("NET", "info" if ok else "error", message)
        if ok:
            self.dns_var.set(False)
        else:
            errors.append(message)
        self.net_status.configure(text="Прокси: системный · DNS: системный")
        if errors and not silent:
            messagebox.showerror("PrivNet", "\n".join(errors))

    def _panic(self) -> None:
        self.log.log("APP", "warn", "Паника: останавливаю службы и восстанавливаю сеть.")
        self._restore_network(silent=True)

        def worker() -> None:
            for key in ("i2p", "tor", "dpi", "dnscrypt"):
                self.services[key].stop()

        threading.Thread(target=worker, daemon=True).start()

    def _save_settings(self) -> None:
        values: dict[str, int] = {}
        for attribute, variable in self.port_vars.items():
            raw = variable.get().strip()
            if not raw.isdigit() or not (1 <= int(raw) <= 65535):
                messagebox.showerror("PrivNet", f"Некорректный порт: {raw}")
                return
            values[attribute] = int(raw)
        if len(set(values.values())) != len(values):
            messagebox.showerror("PrivNet", "Порты не должны совпадать.")
            return
        for attribute, value in values.items():
            setattr(self.settings, attribute, value)
        self.settings.proxy_target = self._proxy_key()
        self.settings.close_to_tray = self.tray_close_var.get()
        self.settings.tor_bridges = self.bridges_text.get("1.0", "end-1c").strip()
        try:
            set_autostart(self.autostart_var.get())
        except OSError as exc:
            messagebox.showerror("PrivNet", f"Не удалось изменить автозапуск: {exc}")
            return
        self.settings.save()
        self.log.log(
            "APP",
            "info",
            "Настройки сохранены. Перезапустите службы, чтобы применить порты.",
        )

    def _start_download(self) -> None:
        if self._download_thread is not None and self._download_thread.is_alive():
            return
        self.download_btn.configure(state="disabled", text="Скачивание...")
        self.log.log("APP", "download", "Начинаю загрузку компонентов...")

        def worker() -> None:
            try:
                download_components(self.log, only_missing=True)
            finally:
                pass

        self._download_thread = threading.Thread(target=worker, daemon=True)
        self._download_thread.start()

    def _restart_admin(self) -> None:
        if any(
            service.state == State.RUNNING for service in self.services.values()
        ) or self.proxy_var.get() or self.dns_var.get():
            messagebox.showinfo(
                "PrivNet", "Сначала остановите службы и отключите сетевую интеграцию."
            )
            return
        if restart_as_admin():
            if self.tray is not None:
                self.tray.stop()
                self.tray = None
            self.root.destroy()
        else:
            messagebox.showerror(
                "PrivNet", "Не удалось перезапустить с правами администратора."
            )

    # ------------------------------------------------------------------
    # Журнал и периодическое обновление
    # ------------------------------------------------------------------

    def _append_log(self, timestamp: str, source: str, level: str, message: str) -> None:
        if not hasattr(self, "log_text"):
            return
        hint = ""
        if source == "TOR":
            match = re.search(r"Bootstrapped (\d+)%", message)
            if match:
                self._tor_progress = int(match.group(1))
                self._tor_problem = False
            elif "Problem bootstrapping" in message:
                self._tor_problem = True
                if not self._tor_hint_shown and not self.settings.tor_bridges.strip():
                    self._tor_hint_shown = True
                    hint = (
                        "Tor не может подключиться напрямую. Включите VPN или "
                        "настройте мосты: «Настройки» → «Мосты Tor» → «Взять мосты "
                        "из Tor Browser» → «Сохранить», затем перезапустите Tor."
                    )
        tag = {
            "error": "error",
            "warn": "warn",
            "download": "download",
            "service": "service",
            "info": "info",
        }.get(level, "service")
        self.log_text.configure(state="normal")
        self.log_text.insert("end", f"[{timestamp}] ", "time")
        self.log_text.insert("end", f"[{source}] ", "source")
        self.log_text.insert("end", message + "\n", tag)
        if hint:
            self.log_text.insert("end", "[PrivNet] ", "source")
            self.log_text.insert("end", hint + "\n", "warn")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _clear_log(self) -> None:
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    def _add_text_actions(self, widget: tk.Text) -> None:
        menu = tk.Menu(
            widget,
            tearoff=0,
            bg=COLORS["panel2"],
            fg=COLORS["text"],
            activebackground=COLORS["accent"],
            activeforeground="#ffffff",
            bd=0,
        )
        menu.add_command(
            label="Копировать", command=lambda: self._copy_selection(widget)
        )
        menu.add_command(
            label="Копировать всё", command=lambda: self._copy_all(widget)
        )

        def popup(event: tk.Event) -> str:
            menu.tk_popup(event.x_root, event.y_root)
            return "break"

        widget.bind("<Button-3>", popup)
        widget.bind("<Control-c>", lambda _event: self._copy_selection(widget))
        widget.bind("<Control-C>", lambda _event: self._copy_selection(widget))
        widget.bind("<Control-a>", lambda _event: self._select_all(widget))
        widget.bind("<Control-A>", lambda _event: self._select_all(widget))

    def _copy_selection(self, widget: tk.Text) -> str:
        try:
            text = widget.get("sel.first", "sel.last")
        except tk.TclError:
            return "break"
        if text:
            widget.clipboard_clear()
            widget.clipboard_append(text)
        return "break"

    def _copy_all(self, widget: tk.Text) -> None:
        text = widget.get("1.0", "end-1c")
        if text:
            widget.clipboard_clear()
            widget.clipboard_append(text)

    def _select_all(self, widget: tk.Text) -> str:
        widget.tag_add("sel", "1.0", "end-1c")
        return "break"

    def _poll(self) -> None:
        try:
            for entry in self.log.drain():
                self._append_log(*entry)
            if self._conflict_report is not None and not self._conflict_rendered:
                self._render_conflicts(self._conflict_report)
            if self.tray is not None:
                while True:
                    try:
                        command = self.tray.commands.get_nowait()
                    except queue.Empty:
                        break
                    if command == "show":
                        self._show_window()
                    elif command == "panic":
                        self._panic()
                    elif command == "exit":
                        self._exit_app()
                        return
            running = False
            for key, service in self.services.items():
                state = service.state
                running = running or state == State.RUNNING
                card = self.cards[key]
                if not service.available:
                    color, status, button = COLORS["muted"], "Не установлен", "Скачать"
                elif state == State.RUNNING:
                    pid = f" · PID {service.pid}" if service.pid else ""
                    color = COLORS["green"]
                    extra = ""
                    if key == "tor" and self._tor_progress is not None:
                        if self._tor_progress >= 100:
                            extra = " · Tor готов"
                        else:
                            color = COLORS["amber"]
                            extra = f" · Tor {self._tor_progress}%"
                            if self._tor_problem:
                                extra += " ⚠"
                    color, status, button = (
                        color,
                        f"Работает{pid}{extra}",
                        "Остановить",
                    )
                elif state == State.ERROR:
                    color, status, button = (
                        COLORS["red"],
                        "Ошибка (см. журнал)",
                        "Запустить",
                    )
                else:
                    color, status, button = COLORS["muted"], "Остановлен", "Запустить"
                card["dot"].configure(foreground=color)  # type: ignore[attr-defined]
                card["status"].configure(text=status, foreground=color)  # type: ignore[attr-defined]
                card["btn"].configure(text=button)  # type: ignore[attr-defined]
                card["ports"].configure(text=self._port_text(key))  # type: ignore[attr-defined]

            self.connect_btn.configure(
                text="Отключить" if running else "Подключить",
                style="Danger.TButton" if running else "Accent.TButton",
            )

            for key, label in self.comp_labels.items():
                exe = self.services[key].exe_path
                if exe.is_file():
                    label.configure(
                        text=f"✓ установлен · {exe.name}",
                        foreground=COLORS["green"],
                    )
                else:
                    label.configure(text="✗ не найден", foreground=COLORS["red"])

            if (
                self._download_thread is not None
                and not self._download_thread.is_alive()
            ):
                self._download_thread = None
                self.download_btn.configure(
                    state="normal", text="Скачать недостающие компоненты"
                )
        finally:
            if not self._closing:
                self.root.after(500, self._poll)

    def _show_window(self) -> None:
        self.root.deiconify()
        self.root.lift()
        try:
            self.root.focus_force()
        except tk.TclError:
            pass

    def _on_close(self) -> None:
        if self.settings.close_to_tray and self.tray is not None:
            self.root.withdraw()
            self.log.log("APP", "info", "Свёрнуто в трей. Выход — через меню иконки.")
            return
        self._exit_app()

    def _exit_app(self) -> None:
        if any(service.state == State.RUNNING for service in self.services.values()):
            if not messagebox.askyesno("PrivNet", "Остановить службы и выйти?"):
                return
        self._restore_network(silent=True)
        for service in self.services.values():
            try:
                service.stop(timeout=2)
            except Exception:  # noqa: BLE001
                pass
        if self.tray is not None:
            self.tray.stop()
            self.tray = None
        self.log.close()
        self._closing = True
        self.root.destroy()


def run() -> int:
    ensure_dirs()
    if os.name == "nt":
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:  # noqa: BLE001
            pass
    root = tk.Tk()
    if os.name == "nt":
        try:
            dpi = ctypes.windll.user32.GetDpiForSystem()
            root.tk.call("tk", "scaling", dpi / 72.0)
        except Exception:  # noqa: BLE001
            pass
    App(root)
    root.mainloop()
    return 0
