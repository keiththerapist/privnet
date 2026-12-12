from __future__ import annotations

import ctypes
import os
import queue
import threading
from ctypes import wintypes

WM_DESTROY = 0x0002
WM_CLOSE = 0x0010
WM_COMMAND = 0x0111
WM_APP = 0x8000
WM_TRAY = WM_APP + 1
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205

NIM_ADD = 0x00000000
NIM_DELETE = 0x00000002
NIF_MESSAGE = 0x01
NIF_ICON = 0x02
NIF_TIP = 0x04
IDI_APPLICATION = 32512
ID_TRAY = 1
ID_SHOW = 100
ID_PANIC = 101
ID_EXIT = 102
MF_STRING = 0x0000
MF_SEPARATOR = 0x0800
TPM_RIGHTBUTTON = 0x0002

HMENU = wintypes.HANDLE
WNDPROC = ctypes.WINFUNCTYPE(
    ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM
)


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", wintypes.HWND),
        ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT),
        ("hIcon", wintypes.HICON),
        ("szTip", wintypes.WCHAR * 128),
        ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD),
        ("szInfo", wintypes.WCHAR * 256),
        ("uVersion", wintypes.UINT),
        ("szInfoTitle", wintypes.WCHAR * 64),
        ("dwInfoFlags", wintypes.DWORD),
        ("guidItem", GUID),
        ("hBalloonIcon", wintypes.HICON),
    ]


class WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wintypes.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HANDLE),
        ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
    ]


def _configure() -> tuple[object, object]:
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    shell32 = ctypes.windll.shell32

    user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
    user32.RegisterClassW.restype = wintypes.ATOM
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.HWND,
        HMENU,
        wintypes.HINSTANCE,
        wintypes.LPVOID,
    ]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.DefWindowProcW.argtypes = [
        wintypes.HWND,
        wintypes.UINT,
        wintypes.WPARAM,
        wintypes.LPARAM,
    ]
    user32.DefWindowProcW.restype = ctypes.c_ssize_t
    user32.CreatePopupMenu.restype = HMENU
    user32.AppendMenuW.argtypes = [
        HMENU,
        wintypes.UINT,
        ctypes.c_size_t,
        wintypes.LPCWSTR,
    ]
    user32.TrackPopupMenu.argtypes = [
        HMENU,
        wintypes.UINT,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.HWND,
        wintypes.LPVOID,
    ]
    shell32.Shell_NotifyIconW.argtypes = [
        wintypes.DWORD,
        ctypes.POINTER(NOTIFYICONDATAW),
    ]
    user32.LoadIconW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR]
    user32.LoadIconW.restype = wintypes.HICON
    user32.GetMessageW.argtypes = [
        ctypes.POINTER(wintypes.MSG),
        wintypes.HWND,
        wintypes.UINT,
        wintypes.UINT,
    ]
    user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.DispatchMessageW.restype = ctypes.c_ssize_t
    user32.PostMessageW.argtypes = [
        wintypes.HWND,
        wintypes.UINT,
        wintypes.WPARAM,
        wintypes.LPARAM,
    ]
    user32.DestroyWindow.argtypes = [wintypes.HWND]
    user32.PostQuitMessage.argtypes = [ctypes.c_int]
    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
    user32.DestroyMenu.argtypes = [wintypes.HMENU]
    kernel32.GetModuleHandleW.restype = wintypes.HINSTANCE
    return user32, kernel32


class TrayIcon:
    """Иконка в системном трее с меню «Открыть / Паника / Выход»."""

    def __init__(self, title: str = "PrivNet") -> None:
        self.commands: "queue.Queue[str]" = queue.Queue()
        self._title = title[:127]
        self._thread = threading.Thread(
            target=self._run, name="PrivNetTray", daemon=True
        )
        self._ready = threading.Event()
        self._hwnd: int | None = None
        self._error: str | None = None
        self._wndproc_cb = WNDPROC(self._wndproc)

    @property
    def available(self) -> bool:
        return self._error is None and self._hwnd is not None

    @property
    def error(self) -> str | None:
        return self._error

    def start(self) -> bool:
        if os.name != "nt":
            self._error = "Трей поддерживается только в Windows."
            return False
        self._thread.start()
        self._ready.wait(timeout=5)
        return self.available

    def stop(self) -> None:
        hwnd = self._hwnd
        if hwnd:
            ctypes.windll.user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)
        if self._thread.is_alive():
            self._thread.join(timeout=3)

    def _run(self) -> None:
        try:
            user32, kernel32 = _configure()
            shell32 = ctypes.windll.shell32
            instance = kernel32.GetModuleHandleW(None)
            class_name = f"PrivNetTray{id(self)}"

            window_class = WNDCLASSW()
            window_class.lpfnWndProc = self._wndproc_cb
            window_class.hInstance = instance
            window_class.lpszClassName = class_name
            if not user32.RegisterClassW(ctypes.byref(window_class)):
                self._error = "RegisterClassW завершился ошибкой."
                return

            hwnd = user32.CreateWindowExW(
                0, class_name, "PrivNet", 0, 0, 0, 0, 0, None, None, instance, None
            )
            if not hwnd:
                self._error = "CreateWindowExW завершился ошибкой."
                return
            self._hwnd = hwnd

            icon = user32.LoadIconW(
                None,
                ctypes.cast(ctypes.c_void_p(IDI_APPLICATION), wintypes.LPCWSTR),
            )
            data = NOTIFYICONDATAW()
            data.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
            data.hWnd = hwnd
            data.uID = ID_TRAY
            data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
            data.uCallbackMessage = WM_TRAY
            data.hIcon = icon
            data.szTip = self._title
            if not shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(data)):
                self._error = "Shell_NotifyIconW(NIM_ADD) завершился ошибкой."
                return
            self._ready.set()

            message = wintypes.MSG()
            while user32.GetMessageW(ctypes.byref(message), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(message))
                user32.DispatchMessageW(ctypes.byref(message))

            shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(data))
            user32.DestroyWindow(hwnd)
        except Exception as exc:  # noqa: BLE001 - трей не должен ронять приложение
            self._error = str(exc)
        finally:
            self._hwnd = None
            self._ready.set()

    def _wndproc(
        self, hwnd: int, message: int, wparam: int, lparam: int
    ) -> int:
        user32 = ctypes.windll.user32
        if message == WM_TRAY:
            event = int(lparam) & 0xFFFF
            if event == WM_LBUTTONDBLCLK:
                self.commands.put("show")
            elif event == WM_RBUTTONUP:
                self._show_menu(hwnd)
            return 0
        if message == WM_COMMAND:
            command = int(wparam) & 0xFFFF
            if command == ID_SHOW:
                self.commands.put("show")
            elif command == ID_PANIC:
                self.commands.put("panic")
            elif command == ID_EXIT:
                self.commands.put("exit")
            return 0
        if message == WM_CLOSE:
            user32.DestroyWindow(hwnd)
            return 0
        if message == WM_DESTROY:
            user32.PostQuitMessage(0)
            return 0
        return user32.DefWindowProcW(hwnd, message, wparam, lparam)

    def _show_menu(self, hwnd: int) -> None:
        user32 = ctypes.windll.user32
        menu = user32.CreatePopupMenu()
        user32.AppendMenuW(menu, MF_STRING, ID_SHOW, "Открыть PrivNet")
        user32.AppendMenuW(menu, MF_STRING, ID_PANIC, "Паника — остановить всё")
        user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
        user32.AppendMenuW(menu, MF_STRING, ID_EXIT, "Выход")
        point = wintypes.POINT()
        user32.GetCursorPos(ctypes.byref(point))
        user32.SetForegroundWindow(hwnd)
        user32.TrackPopupMenu(
            menu, TPM_RIGHTBUTTON, point.x, point.y, 0, hwnd, None
        )
        user32.PostMessageW(hwnd, 0, 0, 0)
        user32.DestroyMenu(menu)
