from __future__ import annotations

from copy import deepcopy
from datetime import datetime
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time
from urllib.parse import urlsplit

VALID_THEMES = ("light", "dark")
VALID_ROUTES = ("direct", "vpn")
VALID_CLOSE_ACTIONS = ("tray", "quit", "ask")
VALID_DNS_INTERVALS = (1, 5, 10, 15, 30)
VALID_LOG_LEVELS = ("action", "warn", "error")
MAX_LOG_ENTRIES = 500

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

RECOMMENDED_SITES: list[dict[str, object]] = [
    {
        "group": "Государство",
        "sites": [
            {"name": "Госуслуги", "domain": "gosuslugi.ru"},
            {"name": "mos.ru", "domain": "mos.ru"},
            {"name": "ФНС", "domain": "nalog.gov.ru"},
            {"name": "ЕМИАС", "domain": "emias.info"},
            {"name": "Почта России", "domain": "pochta.ru"},
            {"name": "РЖД", "domain": "rzd.ru"},
            {"name": "Кремль", "domain": "kremlin.ru"},
            {"name": "Правовой портал", "domain": "pravo.gov.ru"},
            {"name": "Портал НПА", "domain": "regulation.gov.ru"},
        ],
    },
    {
        "group": "Банки и платежи",
        "sites": [
            {"name": "Сбер", "domain": "sberbank.ru"},
            {"name": "Т-Банк", "domain": "tbank.ru"},
            {"name": "ВТБ", "domain": "vtb.ru"},
            {"name": "Альфа-Банк", "domain": "alfabank.ru"},
            {"name": "Газпромбанк", "domain": "gazprombank.ru"},
            {"name": "Райффайзен", "domain": "raiffeisen.ru"},
            {"name": "ПСБ", "domain": "psbank.ru"},
            {"name": "МИР", "domain": "mironline.ru"},
        ],
    },
    {
        "group": "Маркетплейсы",
        "sites": [
            {"name": "Ozon", "domain": "ozon.ru"},
            {"name": "Wildberries", "domain": "wildberries.ru"},
            {"name": "Авито", "domain": "avito.ru"},
            {"name": "Яндекс Маркет", "domain": "market.yandex.ru"},
            {"name": "МегаМаркет", "domain": "megamarket.ru"},
            {"name": "Lamoda", "domain": "lamoda.ru"},
            {"name": "DNS", "domain": "dns-shop.ru"},
            {"name": "Детский мир", "domain": "detmir.ru"},
            {"name": "Золотое яблоко", "domain": "goldapple.ru"},
            {"name": "ВсеИнструменты", "domain": "vseinstrumenty.ru"},
        ],
    },
    {
        "group": "Доставка и продукты",
        "sites": [
            {"name": "Самокат", "domain": "samokat.ru"},
            {"name": "Яндекс Лавка", "domain": "lavka.yandex.ru"},
            {"name": "Пятёрочка", "domain": "5ka.ru"},
            {"name": "Чижик", "domain": "chizhik.club"},
            {"name": "Лента", "domain": "lenta.com"},
            {"name": "Магнит", "domain": "magnit.ru"},
            {"name": "Дикси", "domain": "dixy.ru"},
            {"name": "ВкусВилл", "domain": "vkusvill.ru"},
        ],
    },
    {
        "group": "Кино, музыка, книги",
        "sites": [
            {"name": "Кинопоиск", "domain": "kinopoisk.ru"},
            {"name": "Иви", "domain": "ivi.ru"},
            {"name": "Okko", "domain": "okko.tv"},
            {"name": "Wink", "domain": "wink.ru"},
            {"name": "START", "domain": "start.ru"},
            {"name": "Kion", "domain": "kion.ru"},
            {"name": "Premier", "domain": "premier.one"},
            {"name": "more.tv", "domain": "more.tv"},
            {"name": "Литрес", "domain": "litres.ru"},
        ],
    },
    {
        "group": "Соцсети и сервисы",
        "sites": [
            {"name": "ВКонтакте", "domain": "vk.com"},
            {"name": "Одноклассники", "domain": "ok.ru"},
            {"name": "Mail.ru", "domain": "mail.ru"},
            {"name": "MAX", "domain": "max.ru"},
            {"name": "RuStore", "domain": "rustore.ru"},
            {"name": "Rutube", "domain": "rutube.ru"},
            {"name": "VK Видео", "domain": "vkvideo.ru"},
            {"name": "Яндекс", "domain": "yandex.ru"},
        ],
    },
    {
        "group": "Связь",
        "sites": [
            {"name": "МТС", "domain": "mts.ru"},
            {"name": "МегаФон", "domain": "megafon.ru"},
            {"name": "Билайн", "domain": "beeline.ru"},
            {"name": "Т2", "domain": "t2.ru"},
            {"name": "Ростелеком", "domain": "rt.ru"},
            {"name": "Yota", "domain": "yota.ru"},
        ],
    },
    {
        "group": "Транспорт и карты",
        "sites": [
            {"name": "Aviasales", "domain": "aviasales.ru"},
            {"name": "Туту.ру", "domain": "tutu.ru"},
            {"name": "2ГИС", "domain": "2gis.ru"},
            {"name": "Парковки России", "domain": "parking.mos.ru"},
            {"name": "S7", "domain": "s7.ru"},
        ],
    },
    {
        "group": "Работа и недвижимость",
        "sites": [
            {"name": "hh.ru", "domain": "hh.ru"},
            {"name": "Циан", "domain": "cian.ru"},
            {"name": "Домклик", "domain": "domclick.ru"},
            {"name": "Авто.ру", "domain": "auto.ru"},
            {"name": "Дром", "domain": "drom.ru"},
        ],
    },
    {
        "group": "Здоровье",
        "sites": [
            {"name": "МЕДСИ", "domain": "medsi.ru"},
            {"name": "Семейный доктор", "domain": "fdoctor.ru"},
        ],
    },
    {
        "group": "Прочее",
        "sites": [
            {"name": "Гисметео", "domain": "gismeteo.ru"},
            {"name": "Рамблер", "domain": "rambler.ru"},
        ],
    },
]

# Known companion/CDN domains used alongside popular Russian & IP-check services.
COMPANION_DOMAINS: dict[str, tuple[str, ...]] = {
    "2ip.ru": ("2ip.io",),
    "2ip.io": ("2ip.ru",),
    "wildberries.ru": ("wb.ru", "wbbasket.ru", "wbstatic.net", "wbcdn.ru", "wbx.ru", "user-geo-data.wildberries.ru"),
    "lamoda.ru": ("lmcdn.ru",),
    "gosuslugi.ru": ("gu-st.ru", "esia.gosuslugi.ru"),
    "ozon.ru": ("ozone.ru", "ozonusercontent.com"),
    "sberbank.ru": ("sbrf.ru", "sber.ru"),
    "tbank.ru": ("tinkoff.ru",),
    "yandex.ru": ("yastatic.net", "yandex.net", "ya.ru"),
    "ya.ru": ("yastatic.net", "yandex.net"),
    "vk.com": ("vk.ru", "userapi.com", "vkvideo.ru", "vkuser.net"),
    "ok.ru": ("mycdn.me",),
    "mail.ru": ("imgsmail.ru",),
    "2gis.ru": ("2gis.com",),
    "hh.ru": ("headhunter.ru",),
}


def default_data_dir() -> Path:
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "BypassWay"
    return Path.home() / ".bypassway"


def default_state() -> dict:
    return {
        "theme": "light",
        "sites": [],
        "apps": [],
        "dns": {"enabled": True, "interval_minutes": 5},
        "quic_fallback": True,
        "close_action": "tray",
        "autostart": False,
        "paused": False,
        "updates": {"auto_check": True, "auto_install": False},
        "logs": [],
    }


def normalize_domain(raw: str) -> str:
    value = raw.strip().lower()
    if not value:
        raise ValueError("Введите домен, например example.com")

    candidate = value if "://" in value else f"http://{value}"
    parts = urlsplit(candidate)
    host = parts.netloc
    if not host:
        raise ValueError("Введите домен, например example.com")
    if "@" in host:
        raise ValueError("Укажите домен без логина и пароля")
    if ":" in host:
        raise ValueError("Укажите домен без номера порта")

    host = host.removeprefix("www.").rstrip(".")
    if not host:
        raise ValueError("Введите домен, например example.com")

    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Некорректное имя домена") from exc

    labels = ascii_host.split(".")
    if len(labels) < 2 or labels[-1].isdigit():
        raise ValueError("Введите домен, например example.com")
    if any(not _LABEL_RE.match(label) for label in labels):
        raise ValueError("Некорректное имя домена")

    return host


def normalize_app_path(raw: str, *, must_exist: bool = True) -> Path:
    cleaned = raw.strip().strip('"').strip("'")
    if not cleaned:
        raise ValueError("Укажите путь к EXE-файлу")

    path = Path(cleaned).expanduser().resolve(strict=False)
    if path.suffix.lower() != ".exe":
        raise ValueError("Укажите путь к EXE-файлу")
    if must_exist and not path.is_file():
        raise ValueError("Указанный EXE-файл не найден")
    return path


def _app_key(entry: dict) -> str:
    target = entry.get("path") or entry.get("executable") or ""
    return os.path.normcase(target)


def _format_app_name(path: Path) -> str:
    stem = path.stem.strip()
    if not stem:
        return path.name
    return stem[0].upper() + stem[1:] if stem.islower() else stem


def _sanitize_linked_domains(raw_linked: object, owner_domain: str) -> list[str]:
    if not isinstance(raw_linked, list):
        return []
    result: list[str] = []
    seen = {owner_domain}
    for raw in raw_linked:
        try:
            dom = normalize_domain(str(raw))
        except ValueError:
            continue
        if dom in seen:
            continue
        seen.add(dom)
        result.append(dom)
    return result


def _sanitize_route(value: object) -> str:
    # Fail closed: an unknown/corrupt route must never silently bypass the VPN.
    return value if value in VALID_ROUTES else "vpn"


def _coerce_enabled(value: object, default: bool) -> bool:
    # Only a real JSON boolean counts; strings like "false" or numbers are malformed.
    return value if isinstance(value, bool) else default


def _require_bool(value: object, *, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name}: ожидается true или false")
    return value


def _sanitize_state(raw: object, repairs: list[str] | None = None) -> dict:
    base = default_state()
    if not isinstance(raw, dict):
        return base

    if raw.get("theme") in VALID_THEMES:
        base["theme"] = raw["theme"]
    if raw.get("close_action") in VALID_CLOSE_ACTIONS:
        base["close_action"] = raw["close_action"]
    if isinstance(raw.get("autostart"), bool):
        base["autostart"] = raw["autostart"]
    if isinstance(raw.get("quic_fallback"), bool):
        base["quic_fallback"] = raw["quic_fallback"]
    if "paused" in raw:
        if isinstance(raw.get("paused"), bool):
            base["paused"] = raw["paused"]
        elif repairs is not None:
            repairs.append("paused: некорректное значение → false")

    updates_raw = raw.get("updates")
    if isinstance(updates_raw, dict):
        if "auto_check" in updates_raw:
            if isinstance(updates_raw.get("auto_check"), bool):
                base["updates"]["auto_check"] = updates_raw["auto_check"]
            elif repairs is not None:
                repairs.append("updates.auto_check: некорректное значение → true")
        if "auto_install" in updates_raw:
            if isinstance(updates_raw.get("auto_install"), bool):
                base["updates"]["auto_install"] = updates_raw["auto_install"]
            elif repairs is not None:
                repairs.append("updates.auto_install: некорректное значение → false")

    dns_raw = raw.get("dns")
    if isinstance(dns_raw, dict):
        if isinstance(dns_raw.get("enabled"), bool):
            base["dns"]["enabled"] = dns_raw["enabled"]
        interval = dns_raw.get("interval_minutes")
        if isinstance(interval, int) and not isinstance(interval, bool) and interval in VALID_DNS_INTERVALS:
            base["dns"]["interval_minutes"] = interval

    seen_sites: set[str] = set()
    for item in raw.get("sites", []) if isinstance(raw.get("sites"), list) else []:
        if not isinstance(item, dict):
            continue
        try:
            domain = normalize_domain(str(item.get("domain", "")))
        except ValueError:
            continue
        if domain in seen_sites:
            continue
        seen_sites.add(domain)
        base["sites"].append(
            {
                "domain": domain,
                "route": _sanitize_route(item.get("route")),
                "enabled": _coerce_enabled(item.get("enabled", True), False),
                "include_subdomains": _coerce_enabled(item.get("include_subdomains", True), False),
                "linked_domains": _sanitize_linked_domains(item.get("linked_domains"), domain),
            }
        )
        if item.get("route") not in VALID_ROUTES and repairs is not None:
            repairs.append(f"{domain}: неизвестный маршрут → vpn")
        if not isinstance(item.get("enabled", True), bool) and repairs is not None:
            repairs.append(f"{domain}: некорректный enabled → false")
        if not isinstance(item.get("include_subdomains", True), bool) and repairs is not None:
            repairs.append(f"{domain}: некорректный include_subdomains → false")

    seen_apps: set[str] = set()
    for item in raw.get("apps", []) if isinstance(raw.get("apps"), list) else []:
        if not isinstance(item, dict):
            continue
        raw_path = str(item.get("path") or item.get("executable") or "").strip()
        if not raw_path.lower().endswith(".exe"):
            continue
        key = os.path.normcase(raw_path)
        if key in seen_apps:
            continue
        seen_apps.add(key)
        path_obj = Path(raw_path)
        base["apps"].append(
            {
                "name": str(item.get("name") or _format_app_name(path_obj)),
                "executable": str(item.get("executable") or path_obj.name),
                "path": raw_path,
                "route": _sanitize_route(item.get("route")),
                "enabled": _coerce_enabled(item.get("enabled", True), False),
            }
        )
        if item.get("route") not in VALID_ROUTES and repairs is not None:
            repairs.append(f"{raw_path}: неизвестный маршрут → vpn")
        if not isinstance(item.get("enabled", True), bool) and repairs is not None:
            repairs.append(f"{raw_path}: некорректный enabled → false")

    for item in raw.get("logs", []) if isinstance(raw.get("logs"), list) else []:
        if not isinstance(item, dict):
            continue
        level = item.get("level")
        message = item.get("message")
        timestamp = item.get("time")
        if level in VALID_LOG_LEVELS and isinstance(message, str) and isinstance(timestamp, str):
            base["logs"].append({"time": timestamp, "level": level, "message": message})
        if len(base["logs"]) >= MAX_LOG_ENTRIES:
            break

    return base


class ConfigStore:
    """Thread-safe configuration persistence in JSON."""

    def __init__(self, data_dir: Path | None = None) -> None:
        self.data_dir = (data_dir or default_data_dir()).resolve()
        self.config_path = self.data_dir / "config.json"
        self._lock = threading.RLock()
        self._state = self._load()

    def _quarantine_corrupt_file(self, reason: str) -> dict:
        backup = self.data_dir / f"config.corrupt-{datetime.now():%Y%m%d-%H%M%S-%f}.json"
        note = reason
        try:
            self.config_path.replace(backup)
            note = f"{reason}; сохранён как {backup.name}"
        except OSError:
            pass
        state = default_state()
        state["logs"].insert(
            0,
            {"time": datetime.now().strftime("%H:%M"), "level": "warn", "message": note},
        )
        return state

    def _load(self) -> dict:
        if not self.config_path.exists():
            return default_state()
        try:
            raw = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            # Preserve the damaged file instead of silently overwriting it on the next save.
            return self._quarantine_corrupt_file("config.json повреждён")
        except OSError as exc:
            state = default_state()
            state["logs"].insert(
                0,
                {
                    "time": datetime.now().strftime("%H:%M"),
                    "level": "warn",
                    "message": f"Не удалось прочитать config.json: {exc}",
                },
            )
            return state
        if not isinstance(raw, dict):
            return self._quarantine_corrupt_file("config.json повреждён (ожидался JSON-объект)")
        repairs: list[str] = []
        state = _sanitize_state(raw, repairs=repairs)
        if repairs:
            summary = "; ".join(repairs[:5])
            if len(repairs) > 5:
                summary += f"; ещё {len(repairs) - 5}"
            state["logs"].insert(
                0,
                {
                    "time": datetime.now().strftime("%H:%M"),
                    "level": "warn",
                    "message": f"Конфигурация исправлена: {summary}",
                },
            )
            del state["logs"][MAX_LOG_ENTRIES:]
        return state

    def _save(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self._state, ensure_ascii=False, indent=2)
        fd, tmp_name = tempfile.mkstemp(prefix="config.", suffix=".tmp", dir=self.data_dir)
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
            last_err: OSError | None = None
            for attempt in range(3):
                try:
                    os.replace(tmp_path, self.config_path)
                    last_err = None
                    break
                except PermissionError as exc:
                    last_err = exc
                    if attempt < 2:
                        time.sleep(0.03 * (attempt + 1))
            if last_err is not None:
                raise last_err
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

    def snapshot(self) -> dict:
        with self._lock:
            return deepcopy(self._state)

    def append_log(self, level: str, message: str, *, save: bool = True) -> None:
        if level not in VALID_LOG_LEVELS:
            raise ValueError(f"Unsupported log level: {level}")
        with self._lock:
            entry = {
                "time": datetime.now().strftime("%H:%M"),
                "level": level,
                "message": message,
            }
            self._state["logs"].insert(0, entry)
            del self._state["logs"][MAX_LOG_ENTRIES:]
            if save:
                self._save()

    def set_theme(self, theme: str) -> dict:
        if theme not in VALID_THEMES:
            raise ValueError("Неизвестная тема оформления")
        with self._lock:
            self._state["theme"] = theme
            self._save()
            return self.snapshot()

    def add_sites(
        self,
        domains: list[str],
        route: str = "direct",
        *,
        include_subdomains: bool = True,
        auto_link_companions: bool = True,
    ) -> tuple[dict, int]:
        if route not in VALID_ROUTES:
            raise ValueError("Неизвестный маршрут")
        sub_flag = _require_bool(include_subdomains, name="include_subdomains")
        with self._lock:
            existing = {item["domain"] for item in self._state["sites"]}
            added = 0
            for raw in domains:
                domain = normalize_domain(raw)
                if domain in existing:
                    continue
                existing.add(domain)
                linked = list(COMPANION_DOMAINS.get(domain, ())) if (auto_link_companions and sub_flag) else []
                self._state["sites"].append(
                    {
                        "domain": domain,
                        "route": route,
                        "enabled": True,
                        "include_subdomains": sub_flag,
                        "linked_domains": linked,
                    }
                )
                self.append_log("action", f"Добавлено правило: {domain}", save=False)
                added += 1
            if added:
                self._save()
            return self.snapshot(), added

    def toggle_site(self, domain: str) -> dict:
        with self._lock:
            item = self._find_site(domain)
            item["enabled"] = not item["enabled"]
            state_label = "включено" if item["enabled"] else "отключено"
            self.append_log("action", f"{item['domain']}: {state_label}", save=False)
            self._save()
            return self.snapshot()

    def set_site_route(self, domain: str, route: str) -> dict:
        if route not in VALID_ROUTES:
            raise ValueError("Неизвестный маршрут")
        with self._lock:
            item = self._find_site(domain)
            item["route"] = route
            label = "Напрямую" if route == "direct" else "Через VPN"
            self.append_log("action", f"{item['domain']}: {label}", save=False)
            self._save()
            return self.snapshot()

    def set_site_subdomains(self, domain: str, enabled: bool) -> dict:
        flag = _require_bool(enabled, name="enabled")
        with self._lock:
            item = self._find_site(domain)
            item["include_subdomains"] = flag
            label = "включены" if flag else "отключены"
            self.append_log("action", f"{item['domain']}: поддомены {label}", save=False)
            self._save()
            return self.snapshot()

    def set_site_linked_domains(self, domain: str, linked_domains: list[str]) -> dict:
        with self._lock:
            item = self._find_site(domain)
            cleaned = _sanitize_linked_domains(linked_domains, item["domain"])
            item["linked_domains"] = cleaned
            self.append_log("action", f"{item['domain']}: связанных доменов — {len(cleaned)}", save=False)
            self._save()
            return self.snapshot()

    def remove_site(self, domain: str) -> dict:
        with self._lock:
            target = normalize_domain(domain)
            before = len(self._state["sites"])
            self._state["sites"] = [s for s in self._state["sites"] if s["domain"] != target]
            if len(self._state["sites"]) == before:
                raise KeyError("Сайт не найден в списке")
            self.append_log("action", f"Удалено правило: {target}", save=False)
            self._save()
            return self.snapshot()

    def add_app(self, raw_path: str, route: str = "direct", *, must_exist: bool = True) -> dict:
        if route not in VALID_ROUTES:
            raise ValueError("Неизвестный маршрут")
        path = normalize_app_path(raw_path, must_exist=must_exist)
        key = os.path.normcase(str(path))
        with self._lock:
            if any(_app_key(item) == key for item in self._state["apps"]):
                raise ValueError("Это приложение уже есть в списке")
            self._state["apps"].append(
                {
                    "name": _format_app_name(path),
                    "executable": path.name,
                    "path": str(path),
                    "route": route,
                    "enabled": True,
                }
            )
            self.append_log("action", f"Добавлено приложение: {path.name}", save=False)
            self._save()
            return self.snapshot()

    def toggle_app(self, app_path: str) -> dict:
        with self._lock:
            item = self._find_app(app_path)
            item["enabled"] = not item["enabled"]
            state_label = "включено" if item["enabled"] else "отключено"
            self.append_log("action", f"{item['executable']}: {state_label}", save=False)
            self._save()
            return self.snapshot()

    def set_app_route(self, app_path: str, route: str) -> dict:
        if route not in VALID_ROUTES:
            raise ValueError("Неизвестный маршрут")
        with self._lock:
            item = self._find_app(app_path)
            item["route"] = route
            label = "Напрямую" if route == "direct" else "Через VPN"
            self.append_log("action", f"{item['executable']}: {label}", save=False)
            self._save()
            return self.snapshot()

    def remove_app(self, app_path: str) -> dict:
        target_key = os.path.normcase(app_path)
        with self._lock:
            removed = next((a for a in self._state["apps"] if _app_key(a) == target_key), None)
            if removed is None:
                raise KeyError("Приложение не найдено в списке")
            self._state["apps"] = [a for a in self._state["apps"] if _app_key(a) != target_key]
            self.append_log("action", f"Удалено приложение: {removed['executable']}", save=False)
            self._save()
            return self.snapshot()

    def set_dns_settings(self, enabled: bool, interval_minutes: int) -> dict:
        if not isinstance(enabled, bool):
            raise ValueError("Недопустимое значение автообновления DNS")
        if (
            not isinstance(interval_minutes, int)
            or isinstance(interval_minutes, bool)
            or interval_minutes not in VALID_DNS_INTERVALS
        ):
            raise ValueError("Недопустимый интервал обновления DNS")
        with self._lock:
            prev_interval = self._state["dns"]["interval_minutes"]
            self._state["dns"] = {"enabled": bool(enabled), "interval_minutes": interval_minutes}
            if interval_minutes != prev_interval:
                self.append_log("action", f"Интервал DNS: {interval_minutes} мин", save=False)
            self._save()
            return self.snapshot()

    def set_close_action(self, action: str) -> dict:
        if action not in VALID_CLOSE_ACTIONS:
            raise ValueError("Недопустимое действие при закрытии")
        with self._lock:
            self._state["close_action"] = action
            self._save()
            return self.snapshot()

    def set_autostart(self, enabled: bool) -> dict:
        flag = _require_bool(enabled, name="enabled")
        with self._lock:
            self._state["autostart"] = flag
            self._save()
            return self.snapshot()

    def set_paused(self, enabled: bool) -> dict:
        flag = _require_bool(enabled, name="paused")
        with self._lock:
            self._state["paused"] = flag
            self._save()
            return self.snapshot()

    def set_update_settings(self, auto_check: bool, auto_install: bool) -> dict:
        check_flag = _require_bool(auto_check, name="auto_check")
        install_flag = _require_bool(auto_install, name="auto_install")
        with self._lock:
            self._state["updates"] = {
                "auto_check": check_flag,
                "auto_install": install_flag,
            }
            self._save()
            return self.snapshot()

    def set_quic_fallback(self, enabled: bool) -> dict:
        flag = _require_bool(enabled, name="enabled")
        with self._lock:
            self._state["quic_fallback"] = flag
            label = "включено" if flag else "отключено"
            self.append_log("action", f"Отключение QUIC (HTTP/3) для прямых сайтов {label}", save=False)
            self._save()
            return self.snapshot()

    def clear_logs(self, level: str) -> dict:
        if level not in VALID_LOG_LEVELS:
            raise ValueError("Неизвестный тип журнала")
        with self._lock:
            self._state["logs"] = [entry for entry in self._state["logs"] if entry["level"] != level]
            self._save()
            return self.snapshot()

    def format_logs_text(self) -> str:
        with self._lock:
            return "\n".join(
                f"{entry['time']}\t{entry['level']}\t{entry['message']}"
                for entry in self._state["logs"]
            )

    def _find_site(self, domain: str) -> dict:
        target = normalize_domain(domain)
        for item in self._state["sites"]:
            if item["domain"] == target:
                return item
        raise KeyError("Сайт не найден в списке")

    def _find_app(self, app_path: str) -> dict:
        target_key = os.path.normcase(app_path)
        for item in self._state["apps"]:
            if _app_key(item) == target_key:
                return item
        raise KeyError("Приложение не найдено в списке")
