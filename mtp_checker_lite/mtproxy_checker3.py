#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mtproxy_checker3.py — минимальный MTProto-чекер.

Без scapy, Npcap, nmap и вообще без зависимостей: только сокеты и потоки.
  1) TCP connect по каждому прокси (ядро само шлёт SYN);
  2) настоящее рукопожатие MTProto (obfuscated2 + req_pq -> resPQ
     либо fake-TLS подпись ServerHello — по типу секрета).

Настройки в config.json рядом со скриптом:
    threads          — потоков (по умолчанию 5)
    tcp_timeout      — таймаут TCP-соединения, сек
    mt_timeout       — таймаут рукопожатия, сек
    route_interface  — шлюз-интерфейс MikroTik для строк маршрутов
    sources          — список URL со списками прокси

Результат:
    mtproxy3_ok.txt    — ссылки t.me/proxy рабочих прокси
    mtproxy3_ips.txt   — IP-адреса + готовые строки маршрутов MikroTik
    mtproxy3_check.csv — рабочие прокси с временем TCP и режимом
"""

import argparse
import csv
import hashlib
import hmac
import json
import os
import random
import re
import socket
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.request import Request, urlopen

CONFIG_NAME = "config.json"
CONFIG_DEFAULTS = {
    "threads": 5,
    "tcp_timeout": 5.0,
    "mt_timeout": 8.0,
    "route_interface": "vpn_vds2",
    "sources": [
        "https://raw.githubusercontent.com/tgmtproxy/telegram-mtproto-proxy-list/main/proxies.txt",
        "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/verified.txt",
    ],
}

DC_ID = 2
TAG_ABRIDGED = b"\xef\xef\xef\xef"
TAG_INTERMEDIATE = b"\xee\xee\xee\xee"
TAG_SECURE = b"\xdd\xdd\xdd\xdd"


# --------------------------------------------------------------------------- #
#  config
# --------------------------------------------------------------------------- #
def load_config(path=None):
    if path is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), CONFIG_NAME)
    cfg = dict(CONFIG_DEFAULTS)
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8-sig") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                cfg.update({k: v for k, v in data.items() if k in CONFIG_DEFAULTS})
        except Exception as exc:
            print(f"config: {type(exc).__name__}, беру умолчания")
    else:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        print(f"config: создан {path}")
    return cfg


# --------------------------------------------------------------------------- #
#  AES-256-CTR (нужен для obfuscated2; проверен по FIPS-197 и NIST 800-38A)
# --------------------------------------------------------------------------- #
def _gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _sbox():
    inv = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if _gmul(a, b) == 1:
                inv[a] = b
                break
    out = bytearray(256)
    for a in range(256):
        s = inv[a]
        rot = lambda x, n: ((x << n) | (x >> (8 - n))) & 0xFF
        out[a] = s ^ rot(s, 1) ^ rot(s, 2) ^ rot(s, 3) ^ rot(s, 4) ^ 0x63
    return bytes(out)


SBOX = _sbox()
RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D)


class CTR:
    """AES-256-CTR, счётчик big-endian, как в MTProxy."""

    def __init__(self, key, iv):
        self.rk = self._expand(key)
        self.ctr = int.from_bytes(iv, "big")
        self.pos = 0

    @staticmethod
    def _expand(key):
        nk, nr = 8, 14
        w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
        for i in range(nk, 4 * (nr + 1)):
            t = list(w[i - 1])
            if i % nk == 0:
                t = [SBOX[b] for b in t[1:] + t[:1]]
                t[0] ^= RCON[i // nk - 1]
            elif i % nk == 4:
                t = [SBOX[b] for b in t]
            w.append([w[i - nk][j] ^ t[j] for j in range(4)])
        return bytes(b for word in w for b in word)

    def _block(self, block):
        s = [block[i] ^ self.rk[i] for i in range(16)]
        for rnd in range(1, 14):
            s = [SBOX[b] for b in s]
            s = [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3],
                 s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]
            for c in range(4):
                i = 4 * c
                a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
                s[i] = _gmul(a0, 2) ^ _gmul(a1, 3) ^ a2 ^ a3
                s[i + 1] = a0 ^ _gmul(a1, 2) ^ _gmul(a2, 3) ^ a3
                s[i + 2] = a0 ^ a1 ^ _gmul(a2, 2) ^ _gmul(a3, 3)
                s[i + 3] = _gmul(a0, 3) ^ a1 ^ a2 ^ _gmul(a3, 2)
            off = 16 * rnd
            s = [s[i] ^ self.rk[off + i] for i in range(16)]
        s = [SBOX[b] for b in s]
        s = [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3],
             s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]
        off = 16 * 14
        return bytes(s[i] ^ self.rk[off + i] for i in range(16))

    def crypt(self, data):
        out = bytearray(len(data))
        for i in range(len(data)):
            if self.pos % 16 == 0:
                self.ks = self._block(self.ctr.to_bytes(16, "big"))
                self.ctr = (self.ctr + 1) & ((1 << 128) - 1)
            out[i] = data[i] ^ self.ks[self.pos % 16]
            self.pos += 1
        return bytes(out)

    encrypt = crypt


def _self_test():
    """FIPS-197 (AES-256) + NIST SP 800-38A (CTR). Без этого считать нельзя."""
    key = bytes(range(32))
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert CTR(key, b"\x00" * 16)._block(pt).hex() == "8ea2b7ca516745bfeafc49904b496089", "AES-256 сломан"
    key2 = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    iv2 = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
    pt2 = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    assert CTR(key2, iv2).crypt(pt2).hex() == "601ec313775789a5b7a7f504bbf3d228", "CTR сломан"


_self_test()


# --------------------------------------------------------------------------- #
#  Список прокси
# --------------------------------------------------------------------------- #
QS_RE = re.compile(r"server=([^&\s]+)&(?:amp;)?port=(\d+)&(?:amp;)?secret=([0-9a-fA-F]+)")


def fetch(url):
    req = Request(url, headers={"User-Agent": "mtproxy-check/3"})
    with urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8", "replace")


def parse(text):
    seen, out = set(), []
    for line in text.splitlines():
        m = QS_RE.search(line.strip())
        if not m:
            continue
        server, port, secret = m.group(1), int(m.group(2)), m.group(3).lower()
        key = (server.lower(), port, secret)
        if key in seen:
            continue
        seen.add(key)
        out.append({"server": server, "port": port, "secret": secret})
    return out


def resolve(rec):
    try:
        infos = socket.getaddrinfo(rec["server"], rec["port"], socket.AF_INET, socket.SOCK_STREAM)
        return rec, infos[0][4][0]
    except OSError:
        return rec, None


# --------------------------------------------------------------------------- #
#  MTProto
# --------------------------------------------------------------------------- #
def parse_secret(hex_secret):
    s = hex_secret.lower()
    if len(s) >= 34 and s.startswith("ee"):
        return {"mode": "tls", "key": bytes.fromhex(s[2:34]),
                "domain": bytes.fromhex(s[34:]).decode("ascii", "ignore") if len(s) > 34 else ""}
    if len(s) >= 34 and s.startswith("dd"):
        return {"mode": "dd", "key": bytes.fromhex(s[2:34]), "domain": ""}
    return {"mode": "plain", "key": bytes.fromhex(s[:32].ljust(32, "0")), "domain": ""}


def obf_header(key, tag):
    bad = (b"PVrG", b"GET ", b"POST", b"\xee\xee\xee\xee", b"\xdd\xdd\xdd\xdd")
    while True:
        rnd = bytearray(os.urandom(64))
        if rnd[0] != 0xEF and bytes(rnd[:4]) not in bad and bytes(rnd[4:8]) != b"\x00" * 4:
            break
    rev = bytes(rnd[55:7:-1])
    enc = CTR(hashlib.sha256(bytes(rnd[8:40]) + key).digest(), bytes(rnd[40:56]))
    dec = CTR(hashlib.sha256(rev[:32] + key).digest(), rev[32:48])
    rnd[56:60] = tag
    rnd[60:62] = DC_ID.to_bytes(2, "little", signed=True)
    stream = enc.crypt(bytes(rnd))
    rnd[56:64] = stream[56:64]
    return bytes(rnd), enc, dec


def req_pq(nonce):
    body = (0xBE7E8EF1).to_bytes(4, "little") + nonce
    msg_id = (int(time.time()) << 32) | (random.getrandbits(30) << 2)
    return b"\x00" * 8 + msg_id.to_bytes(8, "little") + len(body).to_bytes(4, "little") + body


def frame(msg, mode):
    if mode == "abridged":
        units = len(msg) >> 2
        return (bytes([units]) if units < 127 else b"\x7f" + units.to_bytes(3, "little")) + msg
    payload = msg + (os.urandom(random.randint(0, 3)) if mode == "dd" else b"")
    return len(payload).to_bytes(4, "little") + payload


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


def read_frame(sock, dec, mode):
    if mode == "abridged":
        first = dec.crypt(recv_exact(sock, 1))[0]
        length = (first << 2) if first < 0x7F else int.from_bytes(dec.crypt(recv_exact(sock, 3)), "little") << 2
    else:
        length = int.from_bytes(dec.crypt(recv_exact(sock, 4)), "little")
    if not 0 < length <= 1 << 20:
        raise ConnectionError("bad length")
    return dec.crypt(recv_exact(sock, length))


def is_res_pq(data, nonce):
    if len(data) < 20 or int.from_bytes(data[0:8], "little") != 0:
        return False
    msg_len = int.from_bytes(data[16:20], "little")
    body = data[20:20 + msg_len]
    return (len(body) >= 20 and int.from_bytes(body[0:4], "little") == 0x05162463
            and body[4:20] == nonce)


def via_server(sock, key, mode, tag):
    header, enc, dec = obf_header(key, tag)
    nonce = os.urandom(16)
    sock.sendall(header + enc.crypt(frame(req_pq(nonce), mode)))
    return is_res_pq(read_frame(sock, dec, mode), nonce)


def client_hello(secret, domain, target=800):
    sess = os.urandom(32)
    suites = bytes.fromhex("130113021303c02bc02fc02cc030009fcca9cca8")
    ext = b""
    if domain:
        name = domain.encode("ascii", "ignore")
        entry = b"\x00" + len(name).to_bytes(2, "big") + name
        ext += b"\x00\x00" + (len(entry) + 2).to_bytes(2, "big") + len(entry).to_bytes(2, "big") + entry
    base = (b"\x03\x03" + b"\x00" * 32 + bytes([len(sess)]) + sess
            + len(suites).to_bytes(2, "big") + suites + b"\x01\x00")
    pad = target - len(base) - len(ext) - 6
    ext_all = ext + b"\x00\x15" + pad.to_bytes(2, "big") + b"\x00" * pad
    body = base + len(ext_all).to_bytes(2, "big") + ext_all
    hs = b"\x16\x03\x01" + (4 + len(body)).to_bytes(2, "big") + b"\x01" + len(body).to_bytes(3, "big") + body
    digest = hmac.new(secret, hs[:11] + b"\x00" * 32 + hs[43:], hashlib.sha256).digest()
    digest = bytes(a ^ b for a, b in zip(digest, b"\x00" * 28 + int(time.time()).to_bytes(4, "little")))
    return hs[:11] + digest + hs[43:], digest


def via_tls(sock, key, domain):
    hello, cdigest = client_hello(key, domain)
    sock.sendall(hello)
    hdr = recv_exact(sock, 5)
    if hdr[0] != 0x16:
        return False
    rec = recv_exact(sock, int.from_bytes(hdr[3:5], "big"))
    if rec[0] != 0x02:
        return False
    ccs = recv_exact(sock, 6)
    app_hdr = recv_exact(sock, 5)
    app = recv_exact(sock, int.from_bytes(app_hdr[3:5], "big"))
    full = hdr + rec + ccs + app_hdr + app
    zeroed = full[:11] + b"\x00" * 32 + full[43:]
    return hmac.new(key, cdigest + zeroed, hashlib.sha256).digest() == full[11:43]


def check(ip, port, secret_hex, timeout, first_sock=None):
    """True — прокси реально ответил по протоколу MTProto."""
    try:
        info = parse_secret(secret_hex)
    except Exception:
        return False, "bad secret"
    if info["mode"] == "tls":
        attempts = [("tls", lambda s: via_tls(s, info["key"], info["domain"]))]
    elif info["mode"] == "dd":
        attempts = [("dd", lambda s: via_server(s, info["key"], "dd", TAG_SECURE)),
                    ("abridged", lambda s: via_server(s, info["key"], "abridged", TAG_ABRIDGED))]
    else:
        attempts = [("abridged", lambda s: via_server(s, info["key"], "abridged", TAG_ABRIDGED)),
                    ("intermediate", lambda s: via_server(s, info["key"], "intermediate", TAG_INTERMEDIATE)),
                    ("dd", lambda s: via_server(s, info["key"], "dd", TAG_SECURE))]

    err = ""
    for idx, (name, fn) in enumerate(attempts):
        sock = first_sock if (idx == 0 and first_sock is not None) else None
        if sock is None:
            try:
                sock = socket.create_connection((ip, port), timeout=timeout)
            except OSError as exc:
                err = f"{name}: {type(exc).__name__}"
                continue
        sock.settimeout(timeout)
        try:
            if fn(sock):
                return True, name
        except (OSError, ConnectionError) as exc:
            err = f"{name}: {type(exc).__name__}"
        finally:
            try:
                sock.close()
            except OSError:
                pass
    return False, err or "no handshake"


# --------------------------------------------------------------------------- #
#  Вывод
# --------------------------------------------------------------------------- #
def link(rec):
    return f"https://t.me/proxy?server={rec['server']}&port={rec['port']}&secret={rec['secret']}"


def write_outputs(rows, cfg):
    with open("mtproxy3_ok.txt", "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(link(r) + "\n")

    ips, seen = [], set()
    for r in rows:
        if r["ip"] not in seen:
            seen.add(r["ip"])
            ips.append(r["ip"])
    with open("mtproxy3_ips.txt", "w", encoding="utf-8") as fh:
        fh.write(f"# mtproto_ok: {len(ips)} IP (verified MTProto handshake)\n")
        for ip in ips:
            fh.write(ip + "\n")
        fh.write("\n# MikroTik: Winbox -> Terminal, paste the block below\n")
        for ip in ips:
            fh.write(f'/ip route add dst-address={ip}/32 gateway={cfg["route_interface"]} comment="mtproto"\n')

    with open("mtproxy3_check.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh, delimiter=";")
        w.writerow(["rank", "tcp_ms", "mtproto", "mode", "server", "aliases", "ip", "port", "secret", "link"])
        for i, r in enumerate(rows, 1):
            w.writerow([i, r["tcp_ms"], "ok", r["mode"], r["server"],
                        "|".join(r.get("aliases", [])), r["ip"], r["port"],
                        r["secret"], link(r)])
    return ips


# --------------------------------------------------------------------------- #
#  main
# --------------------------------------------------------------------------- #
def main():
    ap = argparse.ArgumentParser(description="Минимальный MTProto-чекер: только TCP и сокеты")
    ap.add_argument("--limit", type=int, default=0, help="проверить первые N записей")
    ap.add_argument("--threads", type=int, default=None, help="переопределить threads из config.json")
    ap.add_argument("--config", default=None)
    args = ap.parse_args()

    cfg = load_config(args.config)
    threads = max(1, int(args.threads or cfg["threads"]))
    tcp_timeout = float(cfg["tcp_timeout"])
    mt_timeout = float(cfg["mt_timeout"])
    print(f"config: threads={threads}, tcp_timeout={tcp_timeout}s, "
          f"mt_timeout={mt_timeout}s, шлюз={cfg['route_interface']}")

    t0 = time.time()
    print("Загрузка списков...")
    records, seen = [], set()
    for url in cfg["sources"]:
        try:
            recs = parse(fetch(url))
        except Exception as exc:
            print(f"  {url}: {type(exc).__name__}")
            continue
        name = "/".join(url.split("/")[3:5])
        print(f"  {len(recs):>4} записей — {name}")
        for r in recs:
            key = (r["server"].lower(), r["port"], r["secret"])
            if key not in seen:
                seen.add(key)
                records.append(r)
    if args.limit:
        records = records[:args.limit]
    print(f"  уникальных: {len(records)}")

    print(f"DNS ({threads} потоков)...")
    resolved = []
    with ThreadPoolExecutor(max_workers=threads) as pool:
        for rec, ip in pool.map(resolve, records):
            if ip:
                resolved.append({**rec, "ip": ip})
    if not resolved:
        print("Ничего не разрешилось.")
        return 2

    # уникальность прокси = IP:порт:секрет; полные дубли (другие имена хоста) убираем
    targets = {}
    for rec in resolved:
        key = (rec["ip"], rec["port"], rec["secret"])
        if key in targets:
            targets[key]["aliases"].append(rec["server"])
        else:
            targets[key] = {**rec, "aliases": [rec["server"]]}
    targets = list(targets.values())

    print(f"  хостов: {len(resolved)}, уникальных IP: {len({r['ip'] for r in resolved})}, "
          f"уникальных IP:порт: {len({(r['ip'], r['port']) for r in resolved})}")
    print(f"  целей (IP:порт:секрет): {len(targets)}  "
          f"(убрано полных дублей: {len(resolved) - len(targets)})")

    print(f"TCP + MTProto ({len(targets)} целей, {threads} потоков)...")
    rows, done = [], 0
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {pool.submit(tcp_and_check, t, tcp_timeout, mt_timeout): t for t in targets}
        for fut in futures:
            t = futures[fut]
            done += 1
            res = fut.result()
            if res:
                rows.append(res)
            if done % 50 == 0:
                print(f"  {done}/{len(targets)}, рабочих {len(rows)}")

    rows.sort(key=lambda r: r["tcp_ms"])
    ips = write_outputs(rows, cfg)
    print(f"\nГотово за {time.time() - t0:.1f} c: проверено {len(targets)} -> "
          f"рабочих прокси {len(rows)}")
    print(f"  уникальных IP среди рабочих: {len({r['ip'] for r in rows})}")
    print(f"  уникальных IP:порт среди рабочих: {len({(r['ip'], r['port']) for r in rows})}")
    print(f"  уникальных IP во всех хостах списков: {len({r['ip'] for r in resolved})}")
    print("  mtproxy3_ok.txt | mtproxy3_ips.txt | mtproxy3_check.csv")
    return 0


def tcp_and_check(target, tcp_timeout, mt_timeout):
    t = time.perf_counter()
    try:
        sock = socket.create_connection((target["ip"], target["port"]), timeout=tcp_timeout)
    except OSError:
        return None
    tcp_ms = round((time.perf_counter() - t) * 1000)

    ok, mode = check(target["ip"], target["port"], target["secret"], mt_timeout, first_sock=sock)
    if not ok:
        return None
    return {"server": target["server"], "ip": target["ip"], "port": target["port"],
            "secret": target["secret"], "tcp_ms": tcp_ms, "mode": mode,
            "aliases": target.get("aliases", [])}


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nПрервано")
        sys.exit(130)
