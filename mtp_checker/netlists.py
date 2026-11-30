"""Списки прокси: скачивание, парсинг ссылок, DNS и дедупликация.

Парсер понимает:
  * https://t.me/proxy?server=…&port=…&secret=…  (и t.me с другими схемами)
  * tg://proxy?server=…&port=…&secret=…
  * голую строку host:port:secret

Дедупликация на уровне списка — по (server, port, secret); на уровне проверки —
по (ip, port, secret), при этом все имена хоста собираются в aliases.
"""

import re
import socket
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen

SECRET_RE = re.compile(r"^[0-9a-f]{32,}$")
BARE_RE = re.compile(r"^(?:[a-zA-Z][\w+.-]*://)?([^:/\s]+):(\d+):([0-9a-fA-F]{32,})$")


def fetch(url, timeout=30):
    request = Request(url, headers={"User-Agent": "mtproxy-checker4"})
    with urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", "replace")


def make_record(server, port, secret):
    """Проверяет и нормализует одну запись; None, если данные битые."""
    try:
        server = str(server).strip().lower()
        secret = str(secret).strip().lower()
        port = int(port)
    except (TypeError, ValueError):
        return None
    if not server or not 0 < port < 65536:
        return None
    if not SECRET_RE.match(secret) or len(secret) % 2:
        return None
    return {"server": server, "port": port, "secret": secret}


def parse_line(line):
    """Одна строка -> запись или None."""
    text = (line or "").strip()
    if not text or text.startswith("#"):
        return None

    if "proxy" in text and "?" in text:
        try:
            query = parse_qs(urlsplit(text).query)
        except ValueError:
            query = {}
        server = query.get("server", [None])[0]
        port = query.get("port", [None])[0]
        secret = query.get("secret", [None])[0]
        if server and port and secret:
            return make_record(server, port, secret)

    match = BARE_RE.match(text)
    if match:
        return make_record(match.group(1), match.group(2), match.group(3))
    return None


def parse_text(text):
    """Все строки текста -> список записей без повторов (server, port, secret)."""
    result, seen = [], set()
    for line in (text or "").splitlines():
        record = parse_line(line)
        if record is None:
            continue
        key = (record["server"], record["port"], record["secret"])
        if key in seen:
            continue
        seen.add(key)
        result.append(record)
    return result


def resolve_record(record):
    """Дополняет запись полем ip; при ошибке DNS оставляет ip=None."""
    try:
        info = socket.getaddrinfo(record["server"], record["port"],
                                  socket.AF_INET, socket.SOCK_STREAM)
        record = dict(record)
        record["ip"] = info[0][4][0]
    except OSError:
        record = dict(record)
        record["ip"] = None
    return record


def resolve_all(records, threads=15):
    if not records:
        return []
    with ThreadPoolExecutor(max_workers=max(1, int(threads))) as pool:
        return list(pool.map(resolve_record, records))


def endpoints(records):
    """Схлопывает записи по (ip, port, secret), собирая aliases. ip=None отбрасывается."""
    result, index = [], {}
    for record in records:
        ip = record.get("ip")
        if not ip:
            continue
        key = (ip, record["port"], record["secret"])
        if key in index:
            alias = record["server"]
            if alias not in index[key]["aliases"]:
                index[key]["aliases"].append(alias)
            continue
        item = dict(record)
        item["aliases"] = [record["server"]]
        index[key] = item
        result.append(item)
    return result


def identity_of(record):
    return "%s:%s:%s" % (record["server"], record["port"], record["secret"])
