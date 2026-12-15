# -*- coding: utf-8 -*-
"""
========================================================================================
Revs Vault Studio v1.0.0 — Local Encrypted Password & Identity Vault (S)
Ecosystem: Revs Media (R) · Revs Novel (E) · Revs Clipper (V) · Revs Vault (S)
- Cryptography : Argon2id (64 MiB) + AES-256-GCM (RVLT1 format, AAD-bound header)
- Security     : Zero HTTP API leakage (static UI only, PyWebView bridge only),
                 Win32 secure clipboard (hidden from Win+V & cloud sync, auto-clear),
                 in-memory bytearray key zeroing, auto-lock & brute-force backoff
- Packaging    : PyWebView + Edge Chromium WebView2 frameless desktop shell
========================================================================================
"""

import os
import re
import sys
import copy
import hmac
import json
import time
import uuid
import ctypes
import hashlib
import secrets
import threading
import subprocess
import urllib.parse
from datetime import datetime, timezone
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn

import vault_crypto as vc

_IS_HEALTH_CHECK = "--health-check" in sys.argv

webview = None
if not _IS_HEALTH_CHECK:
    try:
        import webview
    except Exception:
        webview = None


# =============================================================================
# 1. APPLICATION IDENTITY & ECOSYSTEM PATHS
# =============================================================================

APP_ID = "revs_vault_studio"
APP_NAME = "Revs Vault Studio"
APP_VERSION = "1.1.0"
APP_TITLE = "Revs Vault Studio v1.1"
APP_EXE_NAME = "Revs_Vault_Studio.exe"

PROGRAM_DATA = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
REVS_PF_ROOT = r"C:\Program Files\Revs"
REVS_PROGRAMDATA_ROOT = os.path.join(PROGRAM_DATA, "Revs")

if getattr(sys, "frozen", False):
    RUNTIME_DIR = os.path.dirname(os.path.abspath(sys.executable))
    RESOURCE_DIR = getattr(sys, "_MEIPASS", RUNTIME_DIR)
else:
    RUNTIME_DIR = os.path.dirname(os.path.abspath(__file__))
    RESOURCE_DIR = RUNTIME_DIR

WEB_DIR = os.path.join(RESOURCE_DIR, "web")
ASSETS_DIR = os.path.join(RESOURCE_DIR, "assets")


def _detect_installed_mode() -> bool:
    if os.environ.get("REVS_INSTALLED") == "1":
        return True
    try:
        if os.path.isfile(os.path.join(RUNTIME_DIR, "installed_mode.flag")):
            return True
        norm_rt = os.path.normcase(os.path.abspath(RUNTIME_DIR))
        norm_pf = os.path.normcase(os.path.abspath(os.path.join(REVS_PF_ROOT, "Revs_Vault_Studio")))
        if norm_rt.startswith(norm_pf):
            return True
    except Exception:
        pass
    return False


IS_INSTALLED_MODE = _detect_installed_mode()


def _resolve_config_dir() -> str:
    env_dir = os.environ.get("REVS_VAULT_DATA_DIR")
    if env_dir:
        return os.path.abspath(env_dir)
    if IS_INSTALLED_MODE:
        return os.path.join(REVS_PROGRAMDATA_ROOT, "VaultStudio")
    return os.path.join(RUNTIME_DIR, "data")


CONFIG_DIR = _resolve_config_dir()
SETTINGS_FILE = os.path.join(CONFIG_DIR, "settings.json")
DEFAULT_VAULT_PATH = os.path.join(CONFIG_DIR, "vault.rvlt")
WEBVIEW_DATA_DIR = os.path.join(CONFIG_DIR, "WebView2_Data")
APP_MANIFEST_FILE = os.path.join(REVS_PROGRAMDATA_ROOT, "VaultStudio", "app_manifest.json")
REVS_ECOSYSTEM_PREFS_FILE = os.environ.get("REVS_ECOSYSTEM_PREFS_FILE") or os.path.join(
    REVS_PROGRAMDATA_ROOT, "ecosystem_prefs.json"
)

VALID_THEMES = ("purple", "cyan", "oled", "emerald", "crimson", "sakura", "blue", "amber")
THEME_BG_COLORS = {
    "purple": "#0C0A14",
    "cyan": "#081018",
    "oled": "#000000",
    "emerald": "#06120E",
    "crimson": "#140508",
    "sakura": "#150614",
    "blue": "#060B19",
    "amber": "#140B03",
}
VALID_CATEGORIES = ("email", "gaming", "work", "finance", "social", "developer", "other")

DEFAULT_SETTINGS = {
    "language": "auto",
    "theme": "purple",
    "bg_style": "aurora",
    "vault_path": "",
    "auto_lock_minutes": 3,
    "lock_on_minimize": True,
    "clipboard_clear_seconds": 20,
}

_IO_LOCK = threading.RLock()
_LOCAL_HTTP_SERVER = None
_SERVER_PORT = 0
_MAIN_WINDOW = None
_API_INSTANCE = None
_SHUTTING_DOWN = False


def configure_paths(data_dir=None, ecosystem_prefs_file=None):
    """Redirect data/settings/vault/prefs paths dynamically (used by isolated tests)."""
    global CONFIG_DIR, SETTINGS_FILE, DEFAULT_VAULT_PATH, WEBVIEW_DATA_DIR, REVS_ECOSYSTEM_PREFS_FILE
    if data_dir is not None:
        CONFIG_DIR = os.path.abspath(data_dir)
        SETTINGS_FILE = os.path.join(CONFIG_DIR, "settings.json")
        DEFAULT_VAULT_PATH = os.path.join(CONFIG_DIR, "vault.rvlt")
        WEBVIEW_DATA_DIR = os.path.join(CONFIG_DIR, "WebView2_Data")
        os.makedirs(CONFIG_DIR, exist_ok=True)
    if ecosystem_prefs_file is not None:
        REVS_ECOSYSTEM_PREFS_FILE = os.path.abspath(ecosystem_prefs_file)


# =============================================================================
# 2. SAFE JSON SETTINGS & REVS ECOSYSTEM i18n
# =============================================================================

def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_read_json(path: str, default=None):
    try:
        if path and os.path.isfile(path):
            with open(path, "r", encoding="utf-8-sig") as f:
                return json.load(f)
    except Exception:
        pass
    return copy.deepcopy(default) if default is not None else None


def _safe_write_json(path: str, data: dict) -> None:
    with _IO_LOCK:
        abs_path = os.path.abspath(path)
        parent = os.path.dirname(abs_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        raw = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
        vc.atomic_write_bytes(abs_path, raw)


def _get_windows_ui_lcid() -> int:
    """Return Windows UI LCID (mockable in tests)."""
    if sys.platform != "win32":
        return 0x0409
    try:
        return int(ctypes.windll.kernel32.GetUserDefaultUILanguage())
    except Exception:
        return 0x0409


def resolve_effective_language(lang_pref="auto") -> str:
    """
    Resolve effective UI language ('tr' or 'en') per Revs Ecosystem standard:
    - If lang_pref is 'tr' or 'en', return directly.
    - If 'auto':
      1. Check REVS_ECOSYSTEM_PREFS_FILE (effective_language / language)
      2. Fallback to Windows LCID (primary language 0x1F -> 'tr', else 'en').
    """
    pref = str(lang_pref or "auto").strip().lower()
    if pref in ("tr", "en"):
        return pref

    try:
        eco_path = REVS_ECOSYSTEM_PREFS_FILE
        if eco_path and os.path.isfile(eco_path):
            eco = _safe_read_json(eco_path, default={})
            if isinstance(eco, dict):
                eff = str(eco.get("effective_language") or "").strip().lower()
                if eff in ("tr", "en"):
                    return eff
                eco_lang = str(eco.get("language") or "").strip().lower()
                if eco_lang in ("tr", "en"):
                    return eco_lang
    except Exception:
        pass

    lcid = _get_windows_ui_lcid()
    return "tr" if (int(lcid) & 0x3FF) == 0x1F else "en"


def write_ecosystem_language_pref(lang_pref: str):
    pref = str(lang_pref or "auto").strip().lower()
    if pref not in ("auto", "tr", "en"):
        pref = "auto"
    eff = resolve_effective_language(pref) if pref != "auto" else (
        "tr" if (int(_get_windows_ui_lcid()) & 0x3FF) == 0x1F else "en"
    )
    payload = {
        "language": pref,
        "effective_language": eff,
        "updated_at": _now_iso(),
    }
    try:
        _safe_write_json(REVS_ECOSYSTEM_PREFS_FILE, payload)
        return True, payload
    except Exception:
        return False, payload


def load_settings() -> dict:
    """Load non-sensitive settings.json. Never reads or stores secrets."""
    saved = _safe_read_json(SETTINGS_FILE, default={})
    if not isinstance(saved, dict):
        saved = {}
    cfg = copy.deepcopy(DEFAULT_SETTINGS)
    for k in DEFAULT_SETTINGS:
        if k in saved and saved[k] is not None:
            cfg[k] = saved[k]

    if cfg.get("theme") not in VALID_THEMES:
        cfg["theme"] = "purple"
    if cfg.get("bg_style") not in ("aurora", "solid"):
        cfg["bg_style"] = "aurora"
    lang = str(cfg.get("language") or "auto").strip().lower()
    cfg["language"] = lang if lang in ("auto", "tr", "en") else "auto"

    try:
        cfg["auto_lock_minutes"] = max(0, min(120, int(cfg.get("auto_lock_minutes", 3))))
    except (TypeError, ValueError):
        cfg["auto_lock_minutes"] = 3

    cfg["lock_on_minimize"] = bool(cfg.get("lock_on_minimize", True))

    try:
        cfg["clipboard_clear_seconds"] = max(5, min(300, int(cfg.get("clipboard_clear_seconds", 20))))
    except (TypeError, ValueError):
        cfg["clipboard_clear_seconds"] = 20

    vp = str(cfg.get("vault_path") or "").strip()
    cfg["vault_path"] = os.path.abspath(vp) if vp else ""
    cfg["effective_vault_path"] = cfg["vault_path"] or os.path.abspath(DEFAULT_VAULT_PATH)
    cfg["default_vault_path"] = os.path.abspath(DEFAULT_VAULT_PATH)
    cfg["effective_language"] = resolve_effective_language(cfg["language"])
    return cfg


def save_settings_dict(updates: dict, sync_ecosystem: bool = True) -> dict:
    """Persist ONLY whitelisted non-sensitive preferences to settings.json."""
    cur = load_settings()
    clean = {k: cur[k] for k in DEFAULT_SETTINGS}
    lang_changed = False

    if isinstance(updates, dict):
        if updates.get("theme") in VALID_THEMES:
            clean["theme"] = updates["theme"]
        if updates.get("bg_style") in ("aurora", "solid"):
            clean["bg_style"] = updates["bg_style"]
        if "language" in updates:
            lv = str(updates.get("language") or "auto").strip().lower()
            if lv in ("auto", "tr", "en"):
                if lv != clean["language"]:
                    lang_changed = True
                clean["language"] = lv
        if "vault_path" in updates:
            vp = str(updates.get("vault_path") or "").strip()
            clean["vault_path"] = os.path.abspath(vp) if vp else ""
        if "auto_lock_minutes" in updates:
            try:
                clean["auto_lock_minutes"] = max(0, min(120, int(updates["auto_lock_minutes"])))
            except (TypeError, ValueError):
                pass
        if "lock_on_minimize" in updates:
            clean["lock_on_minimize"] = bool(updates["lock_on_minimize"])
        if "clipboard_clear_seconds" in updates:
            try:
                clean["clipboard_clear_seconds"] = max(5, min(300, int(updates["clipboard_clear_seconds"])))
            except (TypeError, ValueError):
                pass

    _safe_write_json(SETTINGS_FILE, clean)
    if sync_ecosystem and lang_changed:
        write_ecosystem_language_pref(clean["language"])
    return load_settings()


# =============================================================================
# 3. WIN32 SECURE CLIPBOARD (Win+V / Cloud Exclusion + Verified Auto-Clear)
# =============================================================================

class Win32SecureClipboard:
    """
    Copies secrets to the Windows clipboard with:
      - ExcludeClipboardContentFromMonitorProcessing (DWORD 0)
      - CanIncludeInClipboardHistory (DWORD 0)
      - CanUploadClipboardDataToCloud (DWORD 0)
    Automatically clears clipboard after N seconds ONLY if clipboard still matches
    the SHA-256 hash of the copied secret.
    """

    CF_UNICODETEXT = 13
    GMEM_MOVEABLE = 0x0002

    def __init__(self):
        self._lock = threading.RLock()
        self._timer = None
        self._secret_hash = None
        self._expires_at = 0.0
        self._clear_seconds = 0
        self._setup_win32()

    def _setup_win32(self):
        self._enabled = (sys.platform == "win32")
        if not self._enabled:
            return
        try:
            self._user32 = ctypes.WinDLL("user32", use_last_error=True)
            self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

            c_void_p = ctypes.c_void_p
            c_size_t = ctypes.c_size_t
            c_uint = ctypes.c_uint
            c_int = ctypes.c_int
            c_wchar_p = ctypes.c_wchar_p

            self._user32.OpenClipboard.argtypes = [c_void_p]
            self._user32.OpenClipboard.restype = c_int
            self._user32.CloseClipboard.argtypes = []
            self._user32.CloseClipboard.restype = c_int
            self._user32.EmptyClipboard.argtypes = []
            self._user32.EmptyClipboard.restype = c_int
            self._user32.SetClipboardData.argtypes = [c_uint, c_void_p]
            self._user32.SetClipboardData.restype = c_void_p
            self._user32.GetClipboardData.argtypes = [c_uint]
            self._user32.GetClipboardData.restype = c_void_p
            self._user32.IsClipboardFormatAvailable.argtypes = [c_uint]
            self._user32.IsClipboardFormatAvailable.restype = c_int
            self._user32.RegisterClipboardFormatW.argtypes = [c_wchar_p]
            self._user32.RegisterClipboardFormatW.restype = c_uint

            self._kernel32.GlobalAlloc.argtypes = [c_uint, c_size_t]
            self._kernel32.GlobalAlloc.restype = c_void_p
            self._kernel32.GlobalLock.argtypes = [c_void_p]
            self._kernel32.GlobalLock.restype = c_void_p
            self._kernel32.GlobalUnlock.argtypes = [c_void_p]
            self._kernel32.GlobalUnlock.restype = c_int
            self._kernel32.GlobalFree.argtypes = [c_void_p]
            self._kernel32.GlobalFree.restype = c_void_p

            self._fmt_exclude_monitor = self._user32.RegisterClipboardFormatW(
                "ExcludeClipboardContentFromMonitorProcessing"
            )
            self._fmt_can_history = self._user32.RegisterClipboardFormatW(
                "CanIncludeInClipboardHistory"
            )
            self._fmt_can_cloud = self._user32.RegisterClipboardFormatW(
                "CanUploadClipboardDataToCloud"
            )
        except Exception:
            self._enabled = False

    def _open_clipboard_retry(self, retries=8) -> bool:
        for _ in range(retries):
            if self._user32.OpenClipboard(None):
                return True
            time.sleep(0.015)
        return False

    def _set_raw_format(self, fmt: int, data_bytes: bytes) -> bool:
        if not fmt:
            return False
        hmem = self._kernel32.GlobalAlloc(self.GMEM_MOVEABLE, len(data_bytes))
        if not hmem:
            return False
        ptr = self._kernel32.GlobalLock(hmem)
        if not ptr:
            self._kernel32.GlobalFree(hmem)
            return False
        try:
            ctypes.memmove(ptr, data_bytes, len(data_bytes))
        finally:
            self._kernel32.GlobalUnlock(hmem)
        res = self._user32.SetClipboardData(fmt, hmem)
        if not res:
            self._kernel32.GlobalFree(hmem)
            return False
        return True

    def _read_unicode_clipboard(self):
        if not self._enabled:
            return None
        if not self._open_clipboard_retry():
            return None
        try:
            if not self._user32.IsClipboardFormatAvailable(self.CF_UNICODETEXT):
                return None
            hmem = self._user32.GetClipboardData(self.CF_UNICODETEXT)
            if not hmem:
                return None
            ptr = self._kernel32.GlobalLock(hmem)
            if not ptr:
                return None
            try:
                return ctypes.wstring_at(ptr)
            finally:
                self._kernel32.GlobalUnlock(hmem)
        finally:
            self._user32.CloseClipboard()

    def copy_text(self, text: str, sensitive: bool = True, clear_seconds: int = 20) -> dict:
        text = str(text or "")
        with self._lock:
            self._cancel_timer_locked()
            ok = False
            if self._enabled and self._open_clipboard_retry():
                try:
                    self._user32.EmptyClipboard()
                    utf16_bytes = (text + "\x00").encode("utf-16-le")
                    ok = self._set_raw_format(self.CF_UNICODETEXT, utf16_bytes)
                    if ok and sensitive:
                        zero_dword = (0).to_bytes(4, "little")
                        self._set_raw_format(self._fmt_exclude_monitor, zero_dword)
                        self._set_raw_format(self._fmt_can_history, zero_dword)
                        self._set_raw_format(self._fmt_can_cloud, zero_dword)
                finally:
                    self._user32.CloseClipboard()
            elif not self._enabled:
                ok = True

            if ok and sensitive and text:
                secs = max(5, min(300, int(clear_seconds)))
                self._secret_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
                self._clear_seconds = secs
                self._expires_at = time.time() + secs
                self._timer = threading.Timer(secs, self._auto_clear_callback, args=(self._secret_hash,))
                self._timer.daemon = True
                self._timer.start()
                return {
                    "success": True,
                    "sensitive": True,
                    "clear_seconds": secs,
                    "expires_at": self._expires_at,
                }

            self._secret_hash = None
            self._expires_at = 0.0
            self._clear_seconds = 0
            return {
                "success": ok,
                "sensitive": False,
                "clear_seconds": 0,
                "expires_at": 0.0,
            }

    def _cancel_timer_locked(self):
        if self._timer is not None:
            try:
                self._timer.cancel()
            except Exception:
                pass
            self._timer = None

    def _auto_clear_callback(self, expected_hash: str):
        with self._lock:
            if self._secret_hash != expected_hash:
                return
            self._clear_if_hash_matches_locked(expected_hash)

    def _clear_if_hash_matches_locked(self, expected_hash: str) -> bool:
        cleared = False
        if not expected_hash:
            return False
        if self._enabled:
            current = self._read_unicode_clipboard()
            if current is not None:
                cur_hash = hashlib.sha256(current.encode("utf-8")).hexdigest()
                if hmac.compare_digest(cur_hash, expected_hash):
                    if self._open_clipboard_retry():
                        try:
                            self._user32.EmptyClipboard()
                            cleared = True
                        finally:
                            self._user32.CloseClipboard()
        else:
            cleared = True

        self._cancel_timer_locked()
        self._secret_hash = None
        self._expires_at = 0.0
        self._clear_seconds = 0
        return cleared

    def clear_if_matches(self) -> bool:
        with self._lock:
            if not self._secret_hash:
                return False
            return self._clear_if_hash_matches_locked(self._secret_hash)

    def get_status(self) -> dict:
        with self._lock:
            if not self._secret_hash or self._expires_at <= time.time():
                return {"active": False, "remaining": 0, "total": 0}
            rem = max(0, int(round(self._expires_at - time.time())))
            return {
                "active": rem > 0,
                "remaining": rem,
                "total": self._clear_seconds,
            }


# =============================================================================
# 4. VAULT SESSION & API BRIDGE (PyWebView Only)
# =============================================================================

class VaultApi:
    """
    Exposes vault operations strictly through PyWebView's JS-Python bridge.
    NEVER exposed over HTTP.
    """

    def __init__(self, kdf_params_override=None):
        self._lock = threading.RLock()
        self._window = None
        self._kdf_override = kdf_params_override

        # In-memory unlocked session state (wiped on lock)
        self._key = None          # bytearray(32) — DEK (RVLT2) or derived key (RVLT1)
        self._salt = None         # bytes(16) — active password slot salt
        self._kdf_params = None   # dict
        self._envelope = None     # dict (RVLT1 or RVLT2 envelope metadata & key_slots)
        self._payload = None      # dict
        self._unlocked_path = None
        self._initial_setup_active = False

        # Auto-lock & brute-force protection state
        self._last_activity = time.monotonic()
        self._failed_attempts = 0
        self._lockout_until = 0.0
        self._last_lock_reason = ""

        self.clipboard = Win32SecureClipboard()
        self._stop_watchdog = threading.Event()
        self._watchdog_thread = threading.Thread(target=self._inactivity_loop, daemon=True)
        self._watchdog_thread.start()

    def attach_window(self, win):
        self._window = win

    def stop_background_tasks(self):
        self._stop_watchdog.set()
        self.lock_vault("shutdown")

    def _inactivity_loop(self):
        while not self._stop_watchdog.wait(1.0):
            try:
                with self._lock:
                    if self._key is None:
                        continue
                    cfg = load_settings()
                    mins = int(cfg.get("auto_lock_minutes", 3))
                    if mins <= 0:
                        continue
                    elapsed = time.monotonic() - self._last_activity
                    if elapsed >= mins * 60:
                        self._lock_unlocked_state_locked("inactivity")
                        self._notify_frontend_locked("inactivity")
            except Exception:
                pass

    def _notify_frontend_locked(self, reason: str):
        win = self._window
        if win is None:
            return
        try:
            js_reason = json.dumps(str(reason or "manual"))
            win.evaluate_js(f"window.__onVaultLocked && window.__onVaultLocked({js_reason});")
        except Exception:
            pass

    def _touch(self):
        self._last_activity = time.monotonic()

    def _active_vault_path(self) -> str:
        cfg = load_settings()
        return cfg["effective_vault_path"]

    def _ensure_rvlt_path(self, raw_path: str) -> str:
        p = str(raw_path or "").strip()
        if not p:
            return os.path.abspath(DEFAULT_VAULT_PATH)
        p = os.path.abspath(p)
        if os.path.isdir(p) or p.endswith(os.sep) or p.endswith("/"):
            return os.path.join(p, "vault.rvlt")
        root, ext = os.path.splitext(p)
        if not ext:
            return p + ".rvlt"
        return p

    def _sync_salt_from_envelope_locked(self):
        if not isinstance(self._envelope, dict):
            self._salt = None
            return
        if self._envelope.get("format_version") == vc.FORMAT_VERSION_V1:
            self._salt = self._envelope.get("legacy_salt")
            return
        pw_slot = (self._envelope.get("key_slots") or {}).get("password") or {}
        if pw_slot.get("salt"):
            try:
                import base64 as _b64
                self._salt = _b64.b64decode(pw_slot["salt"])
            except Exception:
                self._salt = None
        else:
            self._salt = None

    def _lock_unlocked_state_locked(self, reason: str = "manual"):
        if self._key is not None:
            vc.zero_bytearray(self._key)
            self._key = None
        self._salt = None
        self._kdf_params = None
        if isinstance(self._envelope, dict):
            self._envelope.clear()
        self._envelope = None
        self._initial_setup_active = False
        if isinstance(self._payload, dict):
            entries = self._payload.get("entries")
            if isinstance(entries, list):
                for entry in entries:
                    if isinstance(entry, dict):
                        entry.clear()
                entries.clear()
            self._payload.clear()
        self._payload = None
        self._unlocked_path = None
        self._last_lock_reason = reason
        try:
            self.clipboard.clear_if_matches()
        except Exception:
            pass

    def is_unlocked(self) -> bool:
        with self._lock:
            return self._key is not None and self._payload is not None

    # -------------------------------------------------------------------------
    # Boot & Status (Non-Sensitive)
    # -------------------------------------------------------------------------

    def get_boot_payload(self) -> dict:
        """Non-sensitive SSR boot payload injected into index.html."""
        cfg = load_settings()
        vpath = cfg["effective_vault_path"]
        return {
            "app_id": APP_ID,
            "app_name": APP_NAME,
            "app_version": APP_VERSION,
            "language": cfg["language"],
            "effective_language": cfg["effective_language"],
            "theme": cfg["theme"],
            "bg_style": cfg["bg_style"],
            "vault_path": vpath,
            "default_vault_path": cfg["default_vault_path"],
            "vault_exists": os.path.isfile(vpath),
            "auto_lock_minutes": cfg["auto_lock_minutes"],
            "lock_on_minimize": cfg["lock_on_minimize"],
            "clipboard_clear_seconds": cfg["clipboard_clear_seconds"],
        }

    def get_vault_meta(self, custom_path: str = None) -> dict:
        """Safely inspect non-sensitive vault header metadata (format, hint, active recovery slots)."""
        with self._lock:
            target = self._ensure_rvlt_path(custom_path) if custom_path else self._active_vault_path()
            if not os.path.isfile(target):
                return {
                    "success": True,
                    "exists": False,
                    "vault_path": target,
                    "format_version": 0,
                    "vault_id": "",
                    "password_hint": "",
                    "has_recovery_key": False,
                    "has_recovery_file": False,
                    "recovery_created_at": "",
                }
            try:
                meta = vc.read_vault_meta(target)
                meta["success"] = True
                meta["vault_path"] = target
                return meta
            except vc.VaultFormatError as exc:
                return {
                    "success": False,
                    "exists": True,
                    "vault_path": target,
                    "error_code": "corrupt_format",
                    "error": str(exc),
                }

    def get_app_state(self) -> dict:
        with self._lock:
            cfg = load_settings()
            vpath = cfg["effective_vault_path"]
            now_mono = time.monotonic()
            retry_after = max(0, int(round(self._lockout_until - now_mono))) if self._lockout_until > now_mono else 0
            unlocked = self._key is not None and self._payload is not None
            meta = self.get_vault_meta(vpath)
            return {
                "success": True,
                "unlocked": unlocked,
                "vault_exists": os.path.isfile(vpath),
                "vault_path": vpath,
                "default_vault_path": cfg["default_vault_path"],
                "backup_dir": vc.get_backup_dir(vpath),
                "vault_meta": meta,
                "settings": cfg,
                "entry_count": len(self._payload.get("entries", [])) if unlocked else 0,
                "failed_attempts": self._failed_attempts,
                "retry_after": retry_after,
                "last_lock_reason": self._last_lock_reason,
                "clipboard": self.clipboard.get_status(),
            }

    def ping_activity(self) -> dict:
        with self._lock:
            self._touch()
            return {
                "success": True,
                "unlocked": self._key is not None,
                "clipboard": self.clipboard.get_status(),
            }

    # -------------------------------------------------------------------------
    # Vault Lifecycle: Create, Unlock, Lock, Switch, Move, Change Master Password
    # -------------------------------------------------------------------------

    def create_vault(
        self,
        master_password: str,
        custom_path: str = None,
        password_hint: str = "",
        generate_recovery: bool = True,
    ) -> dict:
        with self._lock:
            pw = str(master_password or "")
            if len(pw) < 8:
                return {"success": False, "error_code": "password_too_short", "error": "Master password must be at least 8 characters."}

            target_path = self._ensure_rvlt_path(custom_path) if custom_path else self._active_vault_path()
            if os.path.isfile(target_path):
                return {"success": False, "error_code": "vault_already_exists", "error": "A vault file already exists at this path."}

            self._lock_unlocked_state_locked("recreate")
            try:
                payload, dek, envelope, recovery_key = vc.create_vault_v2_file(
                    target_path,
                    pw,
                    password_hint=password_hint,
                    kdf_params=self._kdf_override,
                    with_recovery_key=bool(generate_recovery),
                )
            except Exception as exc:
                return {"success": False, "error_code": "create_failed", "error": str(exc)}

            default_abs = os.path.abspath(DEFAULT_VAULT_PATH)
            save_path = "" if os.path.normcase(target_path) == os.path.normcase(default_abs) else target_path
            save_settings_dict({"vault_path": save_path}, sync_ecosystem=False)

            self._payload = payload
            self._key = dek
            self._envelope = envelope
            self._kdf_params = envelope.get("kdf_params")
            self._sync_salt_from_envelope_locked()
            self._unlocked_path = target_path
            self._initial_setup_active = bool(generate_recovery)
            self._failed_attempts = 0
            self._lockout_until = 0.0
            self._last_lock_reason = ""
            self._touch()

            res = {
                "success": True,
                "vault_path": target_path,
                "state": self.get_app_state(),
            }
            if recovery_key:
                res["recovery_key"] = recovery_key
                res["recovery_last4"] = vc.recovery_key_last4(recovery_key)
            return res

    def finish_initial_recovery_setup(self, keep_recovery_key: bool = True) -> dict:
        """Close the one-time initial recovery setup window. Optionally revoke key if user skipped."""
        with self._lock:
            if not self.is_unlocked():
                return {"success": False, "error_code": "vault_locked"}
            self._initial_setup_active = False
            if not keep_recovery_key and self._envelope and self._envelope.get("has_recovery_key"):
                self._envelope = vc.revoke_recovery_key_slot(self._envelope)
                self._persist_locked()
            self._touch()
            return {"success": True, "state": self.get_app_state()}

    def unlock_vault(self, master_password: str, custom_path: str = None) -> dict:
        with self._lock:
            now_mono = time.monotonic()
            if self._lockout_until > now_mono:
                rem = max(1, int(round(self._lockout_until - now_mono)))
                return {
                    "success": False,
                    "error_code": "rate_limited",
                    "retry_after": rem,
                    "failed_attempts": self._failed_attempts,
                }

            target_path = self._ensure_rvlt_path(custom_path) if custom_path else self._active_vault_path()
            if not os.path.isfile(target_path):
                return {"success": False, "error_code": "vault_not_found", "error": "Vault file does not exist."}

            pw = str(master_password or "")
            if not pw:
                return {"success": False, "error_code": "empty_password", "error": "Master password is required."}

            try:
                payload, dek, envelope = vc.load_vault_any(target_path, pw)
            except vc.VaultFormatError as exc:
                return {"success": False, "error_code": "corrupt_format", "error": str(exc)}
            except vc.VaultIntegrityError:
                self._failed_attempts += 1
                delay = min(60, 2 ** (self._failed_attempts - 1))
                self._lockout_until = time.monotonic() + delay
                return {
                    "success": False,
                    "error_code": "invalid_password",
                    "retry_after": delay,
                    "failed_attempts": self._failed_attempts,
                }
            except Exception as exc:
                return {"success": False, "error_code": "unlock_error", "error": str(exc)}

            self._lock_unlocked_state_locked("switch")
            self._payload = payload
            self._key = dek
            self._envelope = envelope
            self._kdf_params = envelope.get("kdf_params")
            self._sync_salt_from_envelope_locked()
            self._unlocked_path = target_path
            self._initial_setup_active = False
            self._failed_attempts = 0
            self._lockout_until = 0.0
            self._last_lock_reason = ""
            self._touch()

            if custom_path:
                default_abs = os.path.abspath(DEFAULT_VAULT_PATH)
                save_path = "" if os.path.normcase(target_path) == os.path.normcase(default_abs) else target_path
                save_settings_dict({"vault_path": save_path}, sync_ecosystem=False)

            return {
                "success": True,
                "vault_path": target_path,
                "state": self.get_app_state(),
            }

    def lock_vault(self, reason: str = "manual") -> dict:
        with self._lock:
            self._lock_unlocked_state_locked(reason)
            return {"success": True, "reason": reason, "state": self.get_app_state()}

    def select_vault_path(self, new_path: str) -> dict:
        """Point settings.json to another .rvlt vault path (locks active session)."""
        with self._lock:
            target = self._ensure_rvlt_path(new_path)
            self._lock_unlocked_state_locked("switch_vault")
            self._failed_attempts = 0
            self._lockout_until = 0.0
            default_abs = os.path.abspath(DEFAULT_VAULT_PATH)
            save_path = "" if os.path.normcase(target) == os.path.normcase(default_abs) else target
            save_settings_dict({"vault_path": save_path}, sync_ecosystem=False)
            return {
                "success": True,
                "vault_path": target,
                "vault_exists": os.path.isfile(target),
                "state": self.get_app_state(),
            }

    def move_vault(self, destination_path: str) -> dict:
        """
        Safely move the active unlocked vault to destination_path:
        1. Write encrypted vault atomically to destination_path.
        2. Read back & verify AES-256-GCM integrity with current key.
        3. ONLY after verification succeeds, update settings.json and remove old file.
        """
        with self._lock:
            if not self.is_unlocked():
                return {"success": False, "error_code": "vault_locked"}

            old_path = os.path.abspath(self._unlocked_path)
            new_path = self._ensure_rvlt_path(destination_path)

            if os.path.normcase(old_path) == os.path.normcase(new_path):
                return {"success": True, "vault_path": old_path, "moved": False}

            if os.path.isfile(new_path):
                return {"success": False, "error_code": "target_exists", "error": "Target vault file already exists."}

            try:
                vc.save_vault_envelope_file(
                    new_path,
                    self._payload,
                    self._key,
                    self._envelope,
                    create_backup=False,
                )
                verified = vc.verify_vault_file_with_key(new_path, self._key)
                if not verified:
                    raise vc.VaultIntegrityError("Moved vault verification failed.")
            except Exception as exc:
                # Cleanup partial target without touching original vault!
                try:
                    if os.path.isfile(new_path):
                        os.remove(new_path)
                except OSError:
                    pass
                return {"success": False, "error_code": "move_failed", "error": str(exc)}

            # Verification succeeded — switch pointer first, then delete old file
            default_abs = os.path.abspath(DEFAULT_VAULT_PATH)
            save_path = "" if os.path.normcase(new_path) == os.path.normcase(default_abs) else new_path
            save_settings_dict({"vault_path": save_path}, sync_ecosystem=False)
            self._unlocked_path = new_path

            old_removed = False
            try:
                if os.path.isfile(old_path):
                    os.remove(old_path)
                    old_removed = True
            except OSError:
                old_removed = False

            self._touch()
            return {
                "success": True,
                "old_path": old_path,
                "vault_path": new_path,
                "old_removed": old_removed,
                "state": self.get_app_state(),
            }

    def _verify_and_upgrade_to_v2_locked(self, current_password: str, password_override: str = None):
        """
        Verify current_password against active session; if RVLT1, upgrade envelope in-memory
        to RVLT2 (with fresh 256-bit DEK and vault_id) using password_override or current_password.
        Returns (ok_bool, error_code).
        """
        if not vc.verify_master_password_for_envelope(current_password, self._key, self._envelope):
            return False, "invalid_current_password"
        if self._envelope.get("format_version") == vc.FORMAT_VERSION_V1:
            params = self._kdf_override or self._kdf_params
            new_dek, new_env = vc.upgrade_v1_to_v2_envelope(
                self._payload,
                password_override if password_override is not None else current_password,
                password_hint="",
                kdf_params=params,
            )
            vc.zero_bytearray(self._key)
            self._key = new_dek
            self._envelope = new_env
            self._kdf_params = new_env.get("kdf_params")
            self._sync_salt_from_envelope_locked()
        return True, ""

    def change_master_password(self, current_password: str, new_password: str) -> dict:
        """
        Verify current master password, upgrade RVLT1 -> RVLT2 if needed, and re-wrap
        the password slot with a fresh 16-byte salt while preserving active recovery slots.
        """
        with self._lock:
            if not self.is_unlocked():
                return {"success": False, "error_code": "vault_locked"}
            cur_pw = str(current_password or "")
            new_pw = str(new_password or "")
            if len(new_pw) < 8:
                return {"success": False, "error_code": "password_too_short"}

            was_v1 = self._envelope.get("format_version") == vc.FORMAT_VERSION_V1
            ok, err_code = self._verify_and_upgrade_to_v2_locked(cur_pw, password_override=new_pw)
            if not ok:
                return {"success": False, "error_code": err_code}

            try:
                if not was_v1:
                    params = vc.normalize_kdf_params(self._kdf_override or self._kdf_params)
                    self._envelope["key_slots"]["password"] = vc._wrap_dek_with_password(
                        self._key, new_pw, self._envelope["vault_id"], params
                    )
                    self._envelope["kdf_params"] = params
                    self._kdf_params = params
                    self._sync_salt_from_envelope_locked()
                self._persist_locked()
            except Exception as exc:
                return {"success": False, "error_code": "reencrypt_failed", "error": str(exc)}

            self._touch()
            return {"success": True, "state": self.get_app_state()}

    # -------------------------------------------------------------------------
    # Recovery Key, .rkey File, Password Hint & Emergency Kit (RVLT2)
    # -------------------------------------------------------------------------

    def update_password_hint(self, current_password: str, new_hint: str) -> dict:
        with self._lock:
            if not self.is_unlocked():
                return {"success": False, "error_code": "vault_locked"}
            ok, err_code = self._verify_and_upgrade_to_v2_locked(str(current_password or ""))
            if not ok:
                return {"success": False, "error_code": err_code}
            self._envelope["password_hint"] = vc.sanitize_hint(new_hint)
            self._persist_locked()
            self._touch()
            return {
                "success": True,
                "password_hint": self._envelope["password_hint"],
                "state": self.get_app_state(),
            }

    def setup_or_rotate_recovery_key(self, current_password: str) -> dict:
        """Create or rotate 160-bit recovery key slot (invalidates any previous recovery key)."""
        with self._lock:
            if not self.is_unlocked():
                return {"success": False, "error_code": "vault_locked"}
            ok, err_code = self._verify_and_upgrade_to_v2_locked(str(current_password or ""))
            if not ok:
                return {"success": False, "error_code": err_code}
            try:
                rk, updated_env = vc.attach_recovery_key_slot(
                    self._envelope, self._key, kdf_params=self._kdf_override or self._kdf_params
                )
                self._envelope = updated_env
                self._persist_locked()
            except Exception as exc:
                return {"success": False, "error_code": "recovery_setup_failed", "error": str(exc)}
            self._touch()
            return {
                "success": True,
                "recovery_key": rk,
                "recovery_last4": vc.recovery_key_last4(rk),
                "state": self.get_app_state(),
            }

    def _ensure_rkey_path(self, raw_path: str) -> str:
        p = os.path.abspath(str(raw_path or "").strip())
        if os.path.isdir(p):
            return os.path.join(p, "Revs_Vault_Recovery.rkey")
        _, ext = os.path.splitext(p)
        if ext.lower() != ".rkey":
            return p + ".rkey"
        return p

    def create_or_rotate_recovery_file(self, current_password: str = None, target_path: str = None) -> dict:
        """
        Create or rotate external .rkey (RVKEY1) recovery file.
        Requires current_password unless inside the one-time initial vault creation wizard.
        """
        with self._lock:
            if not self.is_unlocked():
                return {"success": False, "error_code": "vault_locked"}

            if not self._initial_setup_active:
                ok, err_code = self._verify_and_upgrade_to_v2_locked(str(current_password or ""))
                if not ok:
                    return {"success": False, "error_code": err_code}

            out_path = str(target_path or "").strip()
            if not out_path:
                pick = self.pick_rkey_file_save("Revs_Vault_Recovery.rkey")
                if not pick.get("success") or not pick.get("path"):
                    return {"success": False, "cancelled": True}
                out_path = pick["path"]
            out_path = self._ensure_rkey_path(out_path)

            try:
                vault_name = os.path.basename(self._unlocked_path or "vault.rvlt")
                rkey_bytes, updated_env = vc.attach_recovery_file_slot(
                    self._envelope, self._key, vault_name=vault_name
                )
                vc.atomic_write_bytes(out_path, rkey_bytes)
                self._envelope = updated_env
                self._persist_locked()
            except Exception as exc:
                return {"success": False, "error_code": "rkey_create_failed", "error": str(exc)}

            self._touch()
            return {
                "success": True,
                "rkey_path": out_path,
                "state": self.get_app_state(),
            }

    def revoke_recovery_method(self, current_password: str, method: str) -> dict:
        """Permanently revoke recovery_key or recovery_file slot after master password check."""
        with self._lock:
            if not self.is_unlocked():
                return {"success": False, "error_code": "vault_locked"}
            if method not in ("recovery_key", "recovery_file"):
                return {"success": False, "error_code": "unknown_method"}
            if not vc.verify_master_password_for_envelope(str(current_password or ""), self._key, self._envelope):
                return {"success": False, "error_code": "invalid_current_password"}
            if self._envelope.get("format_version") != vc.FORMAT_VERSION_V2:
                return {"success": True, "state": self.get_app_state()}

            if method == "recovery_key":
                self._envelope = vc.revoke_recovery_key_slot(self._envelope)
            else:
                self._envelope = vc.revoke_recovery_file_slot(self._envelope)
            self._persist_locked()
            self._touch()
            return {"success": True, "method": method, "state": self.get_app_state()}

    def export_emergency_kit_html(self, recovery_key: str, target_path: str = None) -> dict:
        """Save offline printable single-page HTML Emergency Kit card."""
        with self._lock:
            if not self.is_unlocked():
                return {"success": False, "error_code": "vault_locked"}
            rk = str(recovery_key or "").strip()
            if not rk:
                return {"success": False, "error_code": "missing_recovery_key"}

            out_path = str(target_path or "").strip()
            if not out_path:
                pick = self.pick_emergency_kit_save("Revs_Vault_Emergency_Kit.html")
                if not pick.get("success") or not pick.get("path"):
                    return {"success": False, "cancelled": True}
                out_path = pick["path"]

            out_path = os.path.abspath(out_path)
            if not out_path.lower().endswith(".html"):
                out_path += ".html"

            cfg = load_settings()
            vault_name = os.path.basename(self._unlocked_path or "vault.rvlt")
            vault_id = str((self._envelope or {}).get("vault_id") or "")
            created_at = str((self._envelope or {}).get("recovery_created_at") or vc.now_iso())
            hint = str((self._envelope or {}).get("password_hint") or "")

            html_doc = vc.render_emergency_kit_html(
                vault_name=vault_name,
                vault_id=vault_id,
                created_at=created_at,
                recovery_key=rk,
                lang=cfg.get("effective_language", "tr"),
                password_hint=hint,
            )
            try:
                vc.atomic_write_bytes(out_path, html_doc.encode("utf-8"))
            except Exception as exc:
                return {"success": False, "error_code": "kit_save_failed", "error": str(exc)}
            self._touch()
            return {"success": True, "path": out_path}

    def reset_password_with_recovery(
        self,
        mode: str,
        secret_or_path: str,
        new_password: str,
        new_hint=None,
        rotate_recovery: bool = False,
        custom_vault_path: str = None,
    ) -> dict:
        """
        Reset master password while vault is locked using recovery_key or .rkey file.
        Applies brute-force escalating backoff on invalid recovery attempts.
        Unlocks the vault directly upon success.
        """
        with self._lock:
            now_mono = time.monotonic()
            if self._lockout_until > now_mono:
                rem = max(1, int(round(self._lockout_until - now_mono)))
                return {
                    "success": False,
                    "error_code": "rate_limited",
                    "retry_after": rem,
                    "failed_attempts": self._failed_attempts,
                }

            target_path = self._ensure_rvlt_path(custom_vault_path) if custom_vault_path else self._active_vault_path()
            if not os.path.isfile(target_path):
                return {"success": False, "error_code": "vault_not_found"}

            new_pw = str(new_password or "")
            if len(new_pw) < 8:
                return {"success": False, "error_code": "password_too_short"}

            if mode not in ("recovery_key", "recovery_file"):
                return {"success": False, "error_code": "unknown_mode"}

            try:
                payload, dek, envelope, rotated_info = vc.reset_master_password_with_recovery(
                    vault_path=target_path,
                    new_password=new_pw,
                    recovery_key=secret_or_path if mode == "recovery_key" else None,
                    rkey_path=secret_or_path if mode == "recovery_file" else None,
                    new_hint=new_hint,
                    rotate_recovery=bool(rotate_recovery),
                    kdf_params=self._kdf_override,
                )
            except vc.VaultKeyMismatchError:
                self._failed_attempts += 1
                delay = min(60, 2 ** (self._failed_attempts - 1))
                self._lockout_until = time.monotonic() + delay
                return {
                    "success": False,
                    "error_code": "wrong_vault_rkey",
                    "retry_after": delay,
                    "failed_attempts": self._failed_attempts,
                }
            except vc.VaultSlotMissingError:
                return {"success": False, "error_code": "slot_not_configured"}
            except FileNotFoundError:
                return {"success": False, "error_code": "rkey_not_found"}
            except (vc.VaultIntegrityError, vc.VaultFormatError):
                self._failed_attempts += 1
                delay = min(60, 2 ** (self._failed_attempts - 1))
                self._lockout_until = time.monotonic() + delay
                return {
                    "success": False,
                    "error_code": "invalid_recovery",
                    "retry_after": delay,
                    "failed_attempts": self._failed_attempts,
                }
            except Exception as exc:
                return {"success": False, "error_code": "recovery_error", "error": str(exc)}

            self._lock_unlocked_state_locked("recovery_reset")
            self._payload = payload
            self._key = dek
            self._envelope = envelope
            self._kdf_params = envelope.get("kdf_params")
            self._sync_salt_from_envelope_locked()
            self._unlocked_path = target_path
            self._initial_setup_active = False
            self._failed_attempts = 0
            self._lockout_until = 0.0
            self._last_lock_reason = ""
            self._touch()

            res = {
                "success": True,
                "vault_path": target_path,
                "state": self.get_app_state(),
            }
            if rotated_info.get("new_recovery_key"):
                res["rotated_recovery_key"] = rotated_info["new_recovery_key"]
                res["rotated_recovery_last4"] = vc.recovery_key_last4(rotated_info["new_recovery_key"])
            return res

    # -------------------------------------------------------------------------
    # Native File / Folder Dialogs (PyWebView)
    # -------------------------------------------------------------------------

    def pick_rkey_file_open(self) -> dict:
        if self._window is None or webview is None:
            return {"success": False, "cancelled": True}
        try:
            dialog_type = getattr(webview, "FileDialog", None)
            open_mode = dialog_type.OPEN if dialog_type is not None else webview.OPEN_DIALOG
            res = self._window.create_file_dialog(
                open_mode,
                allow_multiple=False,
                file_types=("Revs Recovery Key (*.rkey)", "All files (*.*)"),
            )
            if res and len(res) > 0:
                return {"success": True, "path": os.path.abspath(res[0])}
            return {"success": False, "cancelled": True}
        except Exception as exc:
            return {"success": False, "error": str(exc)}

    def pick_rkey_file_save(self, suggested_name: str = "Revs_Vault_Recovery.rkey") -> dict:
        if self._window is None or webview is None:
            return {"success": False, "cancelled": True}
        try:
            dialog_type = getattr(webview, "FileDialog", None)
            save_mode = dialog_type.SAVE if dialog_type is not None else webview.SAVE_DIALOG
            res = self._window.create_file_dialog(
                save_mode,
                save_filename=suggested_name,
                file_types=("Revs Recovery Key (*.rkey)",),
            )
            if res:
                chosen = res[0] if isinstance(res, (list, tuple)) else res
                return {"success": True, "path": self._ensure_rkey_path(str(chosen))}
            return {"success": False, "cancelled": True}
        except Exception as exc:
            return {"success": False, "error": str(exc)}

    def pick_emergency_kit_save(self, suggested_name: str = "Revs_Vault_Emergency_Kit.html") -> dict:
        if self._window is None or webview is None:
            return {"success": False, "cancelled": True}
        try:
            dialog_type = getattr(webview, "FileDialog", None)
            save_mode = dialog_type.SAVE if dialog_type is not None else webview.SAVE_DIALOG
            res = self._window.create_file_dialog(
                save_mode,
                save_filename=suggested_name,
                file_types=("HTML Emergency Kit (*.html)",),
            )
            if res:
                chosen = res[0] if isinstance(res, (list, tuple)) else res
                p = os.path.abspath(str(chosen))
                if not p.lower().endswith(".html"):
                    p += ".html"
                return {"success": True, "path": p}
            return {"success": False, "cancelled": True}
        except Exception as exc:
            return {"success": False, "error": str(exc)}

    def pick_vault_file_open(self) -> dict:
        if self._window is None or webview is None:
            return {"success": False, "cancelled": True}
        try:
            dialog_type = getattr(webview, "FileDialog", None)
            open_mode = dialog_type.OPEN if dialog_type is not None else webview.OPEN_DIALOG
            res = self._window.create_file_dialog(
                open_mode,
                allow_multiple=False,
                file_types=("Revs Vault (*.rvlt)", "All files (*.*)"),
            )
            if res and len(res) > 0:
                return {"success": True, "path": os.path.abspath(res[0])}
            return {"success": False, "cancelled": True}
        except Exception as exc:
            return {"success": False, "error": str(exc)}

    def pick_vault_file_save(self, suggested_name: str = "vault.rvlt") -> dict:
        if self._window is None or webview is None:
            return {"success": False, "cancelled": True}
        try:
            dialog_type = getattr(webview, "FileDialog", None)
            save_mode = dialog_type.SAVE if dialog_type is not None else webview.SAVE_DIALOG
            res = self._window.create_file_dialog(
                save_mode,
                save_filename=suggested_name,
                file_types=("Revs Vault (*.rvlt)",),
            )
            if res:
                chosen = res[0] if isinstance(res, (list, tuple)) else res
                return {"success": True, "path": self._ensure_rvlt_path(str(chosen))}
            return {"success": False, "cancelled": True}
        except Exception as exc:
            return {"success": False, "error": str(exc)}

    def open_backup_folder(self) -> dict:
        vpath = self._active_vault_path()
        bdir = vc.get_backup_dir(vpath)
        try:
            os.makedirs(bdir, exist_ok=True)
            if sys.platform == "win32":
                os.startfile(bdir)
            return {"success": True, "path": bdir}
        except Exception as exc:
            return {"success": False, "error": str(exc), "path": bdir}

    # -------------------------------------------------------------------------
    # Vault Entries CRUD, Grouping, Live TOTP, Search & Audit
    # -------------------------------------------------------------------------

    def _persist_locked(self):
        return vc.save_vault_envelope_file(
            self._unlocked_path,
            self._payload,
            self._key,
            self._envelope,
            create_backup=True,
        )

    def _serialize_entry_card(self, e: dict) -> dict:
        """Card view representation: omits raw password and raw totp_secret, includes live TOTP code."""
        totp_secret = str(e.get("totp_secret") or "").strip()
        totp_live = None
        has_totp = False
        if totp_secret:
            try:
                totp_live = vc.generate_totp(totp_secret)
                has_totp = True
            except Exception:
                has_totp = False

        pwd = str(e.get("password") or "")
        st = vc.evaluate_password_strength(pwd)
        return {
            "id": e.get("id", ""),
            "service": e.get("service", ""),
            "email": e.get("email", ""),
            "username": e.get("username", ""),
            "url": e.get("url", ""),
            "category": e.get("category", "other"),
            "favorite": bool(e.get("favorite", False)),
            "tags": list(e.get("tags") or []),
            "notes_preview": (str(e.get("notes") or "")[:80]),
            "has_notes": bool(str(e.get("notes") or "").strip()),
            "has_password": bool(pwd),
            "password_strength": st,
            "has_totp": has_totp,
            "totp": totp_live,
            "custom_fields_count": len(e.get("custom_fields") or []),
            "created_at": e.get("created_at", ""),
            "updated_at": e.get("updated_at", ""),
        }

    def list_entries(self, query: str = "", category: str = "all", email_filter: str = "", favorites_only: bool = False) -> dict:
        with self._lock:
            if not self.is_unlocked():
                return {"success": False, "error_code": "vault_locked"}
            self._touch()

            entries = self._payload.get("entries", [])
            q = str(query or "").strip().lower()
            cat = str(category or "all").strip().lower()
            ef = str(email_filter or "").strip().lower()

            # Compute email groups & category counts from all entries
            email_counts = {}
            cat_counts = {c: 0 for c in VALID_CATEGORIES}
            fav_count = 0
            for e in entries:
                if e.get("favorite"):
                    fav_count += 1
                ecat = e.get("category", "other")
                if ecat not in cat_counts:
                    ecat = "other"
                cat_counts[ecat] += 1
                em = str(e.get("email") or "").strip().lower()
                if em:
                    email_counts[em] = email_counts.get(em, 0) + 1

            email_groups = [
                {"email": em, "count": cnt}
                for em, cnt in sorted(email_counts.items(), key=lambda x: (-x[1], x[0]))
            ]

            filtered = []
            for e in entries:
                if favorites_only and not e.get("favorite"):
                    continue
                if cat != "all" and e.get("category", "other") != cat:
                    continue
                if ef and str(e.get("email") or "").strip().lower() != ef:
                    continue
                if q:
                    haystack = " ".join([
                        str(e.get("service") or ""),
                        str(e.get("email") or ""),
                        str(e.get("username") or ""),
                        str(e.get("url") or ""),
                        " ".join(e.get("tags") or []),
                        str(e.get("notes") or ""),
                    ]).lower()
                    if q not in haystack:
                        continue
                filtered.append(self._serialize_entry_card(e))

            filtered.sort(key=lambda x: (not x["favorite"], x["service"].lower(), x["email"].lower()))

            return {
                "success": True,
                "entries": filtered,
                "total_count": len(entries),
                "favorites_count": fav_count,
                "category_counts": cat_counts,
                "email_groups": email_groups,
            }

    def get_entry(self, entry_id: str) -> dict:
        with self._lock:
            if not self.is_unlocked():
                return {"success": False, "error_code": "vault_locked"}
            self._touch()
            for e in self._payload.get("entries", []):
                if e.get("id") == entry_id:
                    item = copy.deepcopy(e)
                    totp_secret = str(item.get("totp_secret") or "").strip()
                    item["totp"] = vc.generate_totp(totp_secret) if totp_secret else None
                    item["password_strength"] = vc.evaluate_password_strength(item.get("password", ""))
                    return {"success": True, "entry": item}
            return {"success": False, "error_code": "not_found"}

    def save_entry(self, entry_data: dict) -> dict:
        with self._lock:
            if not self.is_unlocked():
                return {"success": False, "error_code": "vault_locked"}
            self._touch()

            if not isinstance(entry_data, dict):
                return {"success": False, "error_code": "invalid_payload"}

            service = str(entry_data.get("service") or "").strip()
            if not service:
                return {"success": False, "error_code": "service_required"}

            totp_secret = str(entry_data.get("totp_secret") or "").strip()
            if totp_secret and not vc.validate_totp_secret(totp_secret):
                return {"success": False, "error_code": "invalid_totp"}

            cat = str(entry_data.get("category") or "other").strip().lower()
            if cat not in VALID_CATEGORIES:
                cat = "other"

            raw_tags = entry_data.get("tags", [])
            if isinstance(raw_tags, str):
                tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
            elif isinstance(raw_tags, list):
                tags = [str(t).strip() for t in raw_tags if str(t).strip()]
            else:
                tags = []

            raw_custom = entry_data.get("custom_fields", [])
            custom_fields = []
            if isinstance(raw_custom, list):
                for cf in raw_custom:
                    if isinstance(cf, dict):
                        lbl = str(cf.get("label") or "").strip()
                        val = str(cf.get("value") or "").strip()
                        if lbl or val:
                            custom_fields.append({"label": lbl, "value": val})

            ts = vc.now_iso()
            entries = self._payload["entries"]
            eid = str(entry_data.get("id") or "").strip()
            existing = None
            if eid:
                for e in entries:
                    if e.get("id") == eid:
                        existing = e
                        break

            if existing is not None:
                existing["service"] = service
                existing["email"] = str(entry_data.get("email") or "").strip()
                existing["username"] = str(entry_data.get("username") or "").strip()
                existing["password"] = str(entry_data.get("password") or "")
                existing["url"] = str(entry_data.get("url") or "").strip()
                existing["category"] = cat
                existing["favorite"] = bool(entry_data.get("favorite", False))
                existing["tags"] = tags
                existing["totp_secret"] = totp_secret
                existing["notes"] = str(entry_data.get("notes") or "")
                existing["custom_fields"] = custom_fields
                existing["updated_at"] = ts
                saved_entry = existing
            else:
                saved_entry = {
                    "id": uuid.uuid4().hex,
                    "service": service,
                    "email": str(entry_data.get("email") or "").strip(),
                    "username": str(entry_data.get("username") or "").strip(),
                    "password": str(entry_data.get("password") or ""),
                    "url": str(entry_data.get("url") or "").strip(),
                    "category": cat,
                    "favorite": bool(entry_data.get("favorite", False)),
                    "tags": tags,
                    "totp_secret": totp_secret,
                    "notes": str(entry_data.get("notes") or ""),
                    "custom_fields": custom_fields,
                    "created_at": ts,
                    "updated_at": ts,
                }
                entries.append(saved_entry)

            self._persist_locked()
            return {"success": True, "entry": self._serialize_entry_card(saved_entry)}

    def delete_entry(self, entry_id: str) -> dict:
        with self._lock:
            if not self.is_unlocked():
                return {"success": False, "error_code": "vault_locked"}
            self._touch()
            entries = self._payload["entries"]
            before = len(entries)
            self._payload["entries"] = [e for e in entries if e.get("id") != entry_id]
            if len(self._payload["entries"]) == before:
                return {"success": False, "error_code": "not_found"}
            self._persist_locked()
            return {"success": True}

    def toggle_favorite(self, entry_id: str) -> dict:
        with self._lock:
            if not self.is_unlocked():
                return {"success": False, "error_code": "vault_locked"}
            self._touch()
            for e in self._payload["entries"]:
                if e.get("id") == entry_id:
                    e["favorite"] = not bool(e.get("favorite", False))
                    e["updated_at"] = vc.now_iso()
                    self._persist_locked()
                    return {"success": True, "favorite": e["favorite"]}
            return {"success": False, "error_code": "not_found"}

    def get_live_totps(self) -> dict:
        with self._lock:
            if not self.is_unlocked():
                return {"success": False, "error_code": "vault_locked"}
            codes = {}
            for e in self._payload.get("entries", []):
                sec = str(e.get("totp_secret") or "").strip()
                if sec:
                    try:
                        codes[e["id"]] = vc.generate_totp(sec)
                    except Exception:
                        pass
            return {
                "success": True,
                "codes": codes,
                "clipboard": self.clipboard.get_status(),
            }

    def copy_entry_field(self, entry_id: str, field: str) -> dict:
        with self._lock:
            if not self.is_unlocked():
                return {"success": False, "error_code": "vault_locked"}
            self._touch()
            target = None
            for e in self._payload.get("entries", []):
                if e.get("id") == entry_id:
                    target = e
                    break
            if target is None:
                return {"success": False, "error_code": "not_found"}

            cfg = load_settings()
            clear_secs = int(cfg.get("clipboard_clear_seconds", 20))
            if field == "password":
                val = str(target.get("password") or "")
                if not val:
                    return {"success": False, "error_code": "empty_field"}
                res = self.clipboard.copy_text(val, sensitive=True, clear_seconds=clear_secs)
                return res
            if field == "totp":
                sec = str(target.get("totp_secret") or "").strip()
                if not sec:
                    return {"success": False, "error_code": "empty_field"}
                totp = vc.generate_totp(sec)
                res = self.clipboard.copy_text(totp["code"], sensitive=True, clear_seconds=clear_secs)
                res["totp_code"] = totp["code"]
                return res
            if field == "identity":
                val = str(target.get("email") or "").strip() or str(target.get("username") or "").strip()
                if not val:
                    return {"success": False, "error_code": "empty_field"}
                return self.clipboard.copy_text(val, sensitive=False)
            if field == "email":
                val = str(target.get("email") or "").strip()
                if not val:
                    return {"success": False, "error_code": "empty_field"}
                return self.clipboard.copy_text(val, sensitive=False)
            if field == "username":
                val = str(target.get("username") or "").strip()
                if not val:
                    return {"success": False, "error_code": "empty_field"}
                return self.clipboard.copy_text(val, sensitive=False)
            return {"success": False, "error_code": "unknown_field"}

    def copy_secret_text(self, text: str) -> dict:
        with self._lock:
            self._touch()
            cfg = load_settings()
            clear_secs = int(cfg.get("clipboard_clear_seconds", 20))
            return self.clipboard.copy_text(str(text or ""), sensitive=True, clear_seconds=clear_secs)

    def clear_clipboard_now(self) -> dict:
        with self._lock:
            cleared = self.clipboard.clear_if_matches()
            return {"success": True, "cleared": cleared, "clipboard": self.clipboard.get_status()}

    def get_security_audit(self) -> dict:
        with self._lock:
            if not self.is_unlocked():
                return {"success": False, "error_code": "vault_locked"}
            self._touch()
            report = vc.analyze_vault_health(self._payload.get("entries", []))
            return {"success": True, "audit": report}

    # -------------------------------------------------------------------------
    # Generator & Strength Helpers (Work even on setup screen)
    # -------------------------------------------------------------------------

    def generate_password(self, options: dict = None) -> dict:
        opts = options if isinstance(options, dict) else {}
        mode = str(opts.get("mode") or "password").lower()
        if mode == "passphrase":
            res = vc.generate_passphrase(
                word_count=int(opts.get("word_count", 5)),
                separator=str(opts.get("separator", "-")),
                capitalize=bool(opts.get("capitalize", True)),
                include_number=bool(opts.get("include_number", True)),
            )
        else:
            res = vc.generate_password(
                length=int(opts.get("length", 20)),
                use_upper=bool(opts.get("use_upper", True)),
                use_lower=bool(opts.get("use_lower", True)),
                use_digits=bool(opts.get("use_digits", True)),
                use_symbols=bool(opts.get("use_symbols", True)),
                exclude_ambiguous=bool(opts.get("exclude_ambiguous", False)),
            )
        res["success"] = True
        return res

    def evaluate_strength(self, password: str) -> dict:
        return {"success": True, "strength": vc.evaluate_password_strength(str(password or ""))}

    def preview_totp(self, secret_or_uri: str) -> dict:
        try:
            totp = vc.generate_totp(secret_or_uri)
            return {"success": True, "totp": totp}
        except Exception as exc:
            return {"success": False, "error": str(exc)}

    # -------------------------------------------------------------------------
    # Settings & Window Controls
    # -------------------------------------------------------------------------

    def get_settings(self) -> dict:
        return {"success": True, "settings": load_settings()}

    def save_settings(self, updates: dict) -> dict:
        with self._lock:
            self._touch()
            cfg = save_settings_dict(updates or {}, sync_ecosystem=True)
            return {"success": True, "settings": cfg}

    def minimize_window(self):
        with self._lock:
            cfg = load_settings()
            if cfg.get("lock_on_minimize", True) and self.is_unlocked():
                self._lock_unlocked_state_locked("minimize")
                self._notify_frontend_locked("minimize")
        if self._window is not None:
            try:
                self._window.minimize()
            except Exception:
                pass
        return {"success": True}

    def toggle_maximize(self):
        if self._window is not None:
            try:
                self._window.toggle_fullscreen()
            except Exception:
                pass
        return {"success": True}

    def close_app(self):
        force_app_shutdown()
        return {"success": True}

    def start_resize(self, direction: str):
        if sys.platform != "win32":
            return {"success": False}
        try:
            user32 = ctypes.windll.user32
            dir_map = {"l": 1, "r": 2, "t": 3, "tl": 4, "tr": 5, "b": 6, "bl": 7, "br": 8}
            hit = dir_map.get(str(direction or "").lower(), 8)
            hwnd = user32.GetActiveWindow()
            if hwnd:
                user32.ReleaseCapture()
                user32.SendMessageW(hwnd, 0x0112, 0xF000 + hit, 0)
            return {"success": True}
        except Exception:
            return {"success": False}


# =============================================================================
# 5. STATIC-ONLY LOCAL HTTP SERVER (ZERO VAULT / SECRET ENDPOINTS)
# =============================================================================

_ALLOWED_STATIC_FILES = {
    "index.html": "text/html; charset=utf-8",
    "style.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
    "i18n.js": "application/javascript; charset=utf-8",
    "icon.svg": "image/svg+xml",
    "icon.png": "image/png",
    "app_icon.png": "image/png",
}


class _ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _StaticUIHandler(BaseHTTPRequestHandler):
    """
    Strictly static UI file server.
    NO /api/ routes, NO POST/PUT/DELETE, NO access to vault files or secrets.
    """

    def log_message(self, format, *args):
        pass

    def _reject_method(self):
        self.send_error(405, "Method Not Allowed")

    def do_POST(self):
        self._reject_method()

    def do_PUT(self):
        self._reject_method()

    def do_DELETE(self):
        self._reject_method()

    def do_PATCH(self):
        self._reject_method()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        rel = parsed.path.lstrip("/")
        if rel == "":
            rel = "index.html"

        # Strict allowlist: blocks path traversal, /api/*, settings.json, *.rvlt, etc.
        if rel not in _ALLOWED_STATIC_FILES:
            self.send_error(404, "Not Found")
            return

        file_path = os.path.join(WEB_DIR, rel)
        if not os.path.isfile(file_path):
            self.send_error(404, "Not Found")
            return

        ctype = _ALLOWED_STATIC_FILES[rel]
        try:
            if rel == "index.html":
                with open(file_path, "r", encoding="utf-8") as f:
                    html_txt = f.read()
                cfg = load_settings()
                theme = cfg.get("theme", "purple")
                bg_style = cfg.get("bg_style", "aurora")
                eff_lang = cfg.get("effective_language", "tr")

                html_txt = re.sub(r'<html\s+lang="[^"]*"', f'<html lang="{eff_lang}"', html_txt, count=1)
                html_txt = re.sub(r'data-theme="[^"]*"', f'data-theme="{theme}"', html_txt, count=1)
                html_txt = re.sub(r'data-bg-style="[^"]*"', f'data-bg-style="{bg_style}"', html_txt, count=1)

                boot_payload = _API_INSTANCE.get_boot_payload() if _API_INSTANCE is not None else {
                    "language": cfg["language"],
                    "effective_language": eff_lang,
                    "theme": theme,
                    "bg_style": bg_style,
                    "vault_exists": os.path.isfile(cfg["effective_vault_path"]),
                    "vault_path": cfg["effective_vault_path"],
                    "default_vault_path": cfg["default_vault_path"],
                }
                boot_js = json.dumps(boot_payload, ensure_ascii=False).replace("</", "<\\/")
                inject = f"<script>window.__REVS_BOOT__={boot_js};</script>\n</head>"
                if "</head>" in html_txt:
                    html_txt = html_txt.replace("</head>", inject, 1)

                data = html_txt.encode("utf-8")
                cache_hdr = "no-store"
            else:
                with open(file_path, "rb") as f:
                    data = f.read()
                cache_hdr = "no-cache"

            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", cache_hdr)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)
        except Exception:
            self.send_error(500)


def start_local_server(api_instance=None) -> int:
    global _LOCAL_HTTP_SERVER, _SERVER_PORT, _API_INSTANCE
    if api_instance is not None:
        _API_INSTANCE = api_instance
    elif _API_INSTANCE is None:
        _API_INSTANCE = VaultApi()

    if _LOCAL_HTTP_SERVER is not None and _SERVER_PORT > 0:
        return _SERVER_PORT

    server = _ThreadingHTTPServer(("127.0.0.1", 0), _StaticUIHandler)
    _LOCAL_HTTP_SERVER = server
    _SERVER_PORT = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return _SERVER_PORT


def stop_local_server():
    global _LOCAL_HTTP_SERVER, _SERVER_PORT
    if _LOCAL_HTTP_SERVER is not None:
        try:
            _LOCAL_HTTP_SERVER.shutdown()
            _LOCAL_HTTP_SERVER.server_close()
        except Exception:
            pass
    _LOCAL_HTTP_SERVER = None
    _SERVER_PORT = 0


def force_app_shutdown(*_args):
    global _SHUTTING_DOWN, _MAIN_WINDOW
    if _SHUTTING_DOWN:
        return
    _SHUTTING_DOWN = True

    try:
        if _API_INSTANCE is not None:
            _API_INSTANCE.stop_background_tasks()
    except Exception:
        pass
    try:
        stop_local_server()
    except Exception:
        pass
    try:
        if _MAIN_WINDOW is not None:
            win = _MAIN_WINDOW
            _MAIN_WINDOW = None
            win.destroy()
    except Exception:
        pass


# =============================================================================
# 6. STANDARD REVS ECOSYSTEM --health-check CLI (<1s, NO GUI)
# =============================================================================

def _check_webview2_installed() -> bool:
    if sys.platform != "win32":
        return False
    try:
        import winreg
        guid = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
        keys = [
            (winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{guid}"),
            (winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\Microsoft\EdgeUpdate\Clients\{guid}"),
            (winreg.HKEY_CURRENT_USER, rf"SOFTWARE\Microsoft\EdgeUpdate\Clients\{guid}"),
        ]
        for hive, subkey in keys:
            try:
                with winreg.OpenKey(hive, subkey) as k:
                    pv, _ = winreg.QueryValueEx(k, "pv")
                    if pv:
                        return True
            except OSError:
                continue
    except Exception:
        pass
    return False


def _test_dir_writable(dir_path: str):
    try:
        os.makedirs(dir_path, exist_ok=True)
        probe = os.path.join(dir_path, f".revs_write_probe_{os.getpid()}_{secrets.token_hex(4)}.tmp")
        with open(probe, "w", encoding="utf-8") as f:
            f.write("ok")
        os.remove(probe)
        return True, ""
    except Exception as exc:
        return False, str(exc)


def compute_health_payload() -> dict:
    issues = []
    cfg = load_settings()
    data_dir = os.path.abspath(CONFIG_DIR)
    data_dir_writable, write_err = _test_dir_writable(data_dir)
    if not data_dir_writable:
        issues.append(f"data_dir_not_writable:{write_err}")

    # Verify crypto stack (Argon2id + AES-256-GCM + RVLT2 Envelope) with fast self-check
    crypto_ok = False
    try:
        test_dek = bytearray(os.urandom(vc.DEK_LEN))
        test_vid = uuid.uuid4().hex
        try:
            slot = vc._wrap_dek_with_password(test_dek, "health-probe", test_vid, vc.TEST_KDF_PARAMS)
            env = {
                "format_version": vc.FORMAT_VERSION_V2,
                "vault_id": test_vid,
                "password_hint": "",
                "key_slots": {"password": slot},
            }
            blob = vc.encrypt_vault_v2_bytes(vc.create_empty_vault_payload(), test_dek, env)
            _, dec_dek, _ = vc.decrypt_vault_any_bytes(blob, "health-probe")
            vc.zero_bytearray(dec_dek)
            crypto_ok = True
        finally:
            vc.zero_bytearray(test_dek)
    except Exception as exc:
        issues.append(f"crypto_self_test_failed:{exc}")

    required_web = ("index.html", "style.css", "app.js", "i18n.js", "icon.svg")
    missing_web = [f for f in required_web if not os.path.isfile(os.path.join(WEB_DIR, f))]
    web_assets_ok = len(missing_web) == 0
    if not web_assets_ok:
        issues.append(f"web_assets_missing:{','.join(missing_web)}")

    webview2_ok = _check_webview2_installed()
    if not webview2_ok:
        issues.append("webview2_runtime_missing")

    critical_fail = (not data_dir_writable) or (not crypto_ok) or (not web_assets_ok)
    if critical_fail:
        status = "broken"
    elif issues:
        status = "degraded"
    else:
        status = "healthy"

    exe_path = os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__)
    return {
        "status": status,
        "app_id": APP_ID,
        "name": APP_NAME,
        "version": APP_VERSION,
        "exe_name": APP_EXE_NAME,
        "exe_path": exe_path,
        "data_dir": data_dir,
        "data_dir_writable": data_dir_writable,
        "vault_path": cfg["effective_vault_path"],
        "vault_exists": os.path.isfile(cfg["effective_vault_path"]),
        "manifest_path": os.path.abspath(APP_MANIFEST_FILE),
        "crypto_ok": crypto_ok,
        "web_assets_ok": web_assets_ok,
        "webview2_ok": webview2_ok,
        "effective_language": cfg["effective_language"],
        "issues": issues,
    }


def run_health_check() -> int:
    payload = compute_health_payload()
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    print(json.dumps(payload, ensure_ascii=False, indent=2), flush=True)
    return 1 if payload.get("status") == "broken" else 0


# =============================================================================
# 7. PYWEBVIEW MAIN LAUNCHER
# =============================================================================

def main():
    global _MAIN_WINDOW, _API_INSTANCE
    if webview is None:
        print("[ERROR] pywebview is not installed.", file=sys.stderr)
        sys.exit(1)

    os.makedirs(CONFIG_DIR, exist_ok=True)
    os.makedirs(WEBVIEW_DATA_DIR, exist_ok=True)

    cfg = load_settings()
    bg_hex = THEME_BG_COLORS.get(cfg.get("theme", "purple"), "#0C0A14")

    api = VaultApi()
    _API_INSTANCE = api
    port = start_local_server(api)
    url = f"http://127.0.0.1:{port}/index.html"

    win = webview.create_window(
        title=APP_TITLE,
        url=url,
        js_api=api,
        width=1280,
        height=820,
        min_size=(1024, 680),
        frameless=True,
        easy_drag=False,
        background_color=bg_hex,
    )
    _MAIN_WINDOW = win
    api.attach_window(win)

    def _on_minimized():
        try:
            c = load_settings()
            if c.get("lock_on_minimize", True) and api.is_unlocked():
                api.lock_vault("minimize")
                api._notify_frontend_locked("minimize")
        except Exception:
            pass

    def _on_closed():
        force_app_shutdown()

    try:
        win.events.minimized += _on_minimized
        win.events.closed += _on_closed
    except Exception:
        pass

    ico_path = os.path.join(ASSETS_DIR, "revs_vault.ico")
    start_kwargs = {
        "gui": "edgechromium",
        "storage_path": WEBVIEW_DATA_DIR,
        "private_mode": False,
        "debug": False,
    }
    if os.path.isfile(ico_path):
        start_kwargs["icon"] = ico_path

    try:
        webview.start(**start_kwargs)
    except TypeError:
        start_kwargs.pop("icon", None)
        webview.start(**start_kwargs)
    finally:
        force_app_shutdown()


if __name__ == "__main__":
    if _IS_HEALTH_CHECK:
        sys.exit(run_health_check())
    main()
