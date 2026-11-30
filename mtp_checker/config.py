"""Чтение и валидация config.json.

Модуль не ходит в сеть и не трогает базу. Все значения с умолчаниями, неизвестные ключи
игнорируются, некорректные — заменяются умолчаниями с предупреждением.
"""

import json
import os

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_NAME = "config.json"

DEFAULTS = {
    "threads": 15,
    "tcp_timeout": 5.0,
    "mt_timeout": 8.0,
    "half_life_days": 7,
    "min_eff": 2,
    "route_interface": "vpn_vds2",
    "route_comment": "mtproto",
    "stale_warn_hours": 24,
    "dormant_fail_streak": 5,
    "dormant_no_success_days": 14,
    "dormant_batch": 10,
    "absent_to_dormant_days": 30,
    "archive_days": 180,
    "compact_observations": 100,
    "seed_from_v3": True,
    "control_targets": ["1.1.1.1:443", "api.k240.ru:1883"],
    "control_timeout": 5.0,
    "watchdog_every_checks": 50,
    "watchdog_every_sec": 60,
    "sources": [
        "https://raw.githubusercontent.com/tgmtproxy/telegram-mtproto-proxy-list/main/proxies.txt",
        "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/verified.txt",
    ],
}


def config_path(path=None):
    if path:
        return path
    return os.path.join(PROJECT_DIR, CONFIG_NAME)


def parse_endpoint(text):
    """'host:port' -> (host, port). Поднимает ValueError на мусоре."""
    text = str(text).strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    if "/" in text:
        text = text.split("/", 1)[0]
    host, sep, port = text.rpartition(":")
    if not sep or not host:
        raise ValueError("нужен формат host:port: %r" % (text,))
    return host, int(port)


def _as_float(cfg, key, minimum=None):
    try:
        value = float(cfg[key])
    except (TypeError, ValueError):
        print("config: %s не число, беру умолчание %r" % (key, DEFAULTS[key]))
        return DEFAULTS[key]
    if minimum is not None and value < minimum:
        print("config: %s вне диапазона, беру умолчание %r" % (key, DEFAULTS[key]))
        return DEFAULTS[key]
    return value


def _as_int(cfg, key, minimum=None):
    try:
        value = int(cfg[key])
    except (TypeError, ValueError):
        print("config: %s не целое, беру умолчание %r" % (key, DEFAULTS[key]))
        return DEFAULTS[key]
    if minimum is not None and value < minimum:
        print("config: %s вне диапазона, беру умолчание %r" % (key, DEFAULTS[key]))
        return DEFAULTS[key]
    return value


def _as_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on", "да")
    return bool(value)


def validate(cfg):
    """Приводит конфиг к рабочим типам и проверяет обязательные списки."""
    out = dict(DEFAULTS)
    out.update({k: v for k, v in cfg.items() if k in DEFAULTS})

    out["threads"] = _as_int(out, "threads", 1)
    out["tcp_timeout"] = _as_float(out, "tcp_timeout", 0.1)
    out["mt_timeout"] = _as_float(out, "mt_timeout", 0.1)
    out["half_life_days"] = _as_float(out, "half_life_days", 0.01)
    out["min_eff"] = _as_float(out, "min_eff", 0.0)
    out["stale_warn_hours"] = _as_float(out, "stale_warn_hours", 0.0)
    out["dormant_fail_streak"] = _as_int(out, "dormant_fail_streak", 1)
    out["dormant_no_success_days"] = _as_float(out, "dormant_no_success_days", 0.0)
    out["dormant_batch"] = _as_int(out, "dormant_batch", 0)
    out["absent_to_dormant_days"] = _as_float(out, "absent_to_dormant_days", 0.0)
    out["archive_days"] = _as_float(out, "archive_days", 0.0)
    out["compact_observations"] = _as_int(out, "compact_observations", 1)
    out["seed_from_v3"] = _as_bool(out.get("seed_from_v3", DEFAULTS["seed_from_v3"]))
    out["control_timeout"] = _as_float(out, "control_timeout", 0.1)
    out["watchdog_every_checks"] = _as_int(out, "watchdog_every_checks", 1)
    out["watchdog_every_sec"] = _as_float(out, "watchdog_every_sec", 1.0)

    controls = out.get("control_targets")
    if not isinstance(controls, list):
        print("config: control_targets не список, беру умолчания")
        controls = list(DEFAULTS["control_targets"])
    parsed = []
    for item in controls:
        try:
            parsed.append(parse_endpoint(item))
        except (TypeError, ValueError):
            print("config: пропускаю контрольную цель %r" % (item,))
    out["control_targets"] = parsed

    sources = out.get("sources")
    if not isinstance(sources, list):
        print("config: sources не список, беру умолчания")
        sources = list(DEFAULTS["sources"])
    out["sources"] = [str(s).strip() for s in sources if str(s).strip()]

    return out


def load_config(path=None):
    """Читает конфиг, при отсутствии создаёт файл с умолчаниями."""
    path = config_path(path)
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8-sig") as fh:
                data = json.load(fh)
        except Exception as exc:  # noqa: BLE001 - конфиг не должен ронять запуск
            print("config: %s, беру умолчания" % type(exc).__name__)
            data = {}
        if not isinstance(data, dict):
            print("config: ожидался объект, беру умолчания")
            data = {}
    else:
        data = {}
        write_defaults(path)
        print("config: создан %s" % path)
    return validate(data)


def write_defaults(path=None):
    path = config_path(path)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(DEFAULTS, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


if __name__ == "__main__":
    cfg = load_config()
    print(json.dumps(cfg, indent=2, ensure_ascii=False))
