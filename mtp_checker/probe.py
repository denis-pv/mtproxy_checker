"""Протокольный слой MTProto: TCP + руками написанный AES-256-CTR + рукопожатие.

Перенесено из mtproxy_checker3 без изменения криптографии:
  * AES-256-CTR (проверяется по FIPS-197 и NIST SP 800-38A при импорте);
  * obfuscated2 + req_pq_multi -> resPQ (32hex и dd-секреты);
  * fake-TLS: ClientHello с HMAC(secret, hello) и проверка подписи ServerHello (ee-секреты);
  * перебор режимов abridged -> intermediate -> dd, если режим не подошёл.

Наружу отдаётся probe() -> ProbeResult с классификацией ошибки; решение «учитывать ли
наблюдение в рейтинге» принимает вызывающий код.
"""

import hashlib
import hmac
import os
import random
import socket
import struct
import time
from dataclasses import dataclass

DC_ID = 2
TAG_ABRIDGED = b"\xef\xef\xef\xef"
TAG_INTERMEDIATE = b"\xee\xee\xee\xee"
TAG_SECURE = b"\xdd\xdd\xdd\xdd"


@dataclass(frozen=True)
class ProbeResult:
    """Результат проверки одной цели."""

    ok: bool
    tcp_ok: bool
    mode: str = None
    tcp_ms: int = None
    error: str = None
    detail: str = None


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

    def rot(x, n):
        return ((x << n) | (x >> (8 - n))) & 0xFF

    for a in range(256):
        s = inv[a]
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


def self_test():
    """FIPS-197 (AES-256) + NIST SP 800-38A (CTR). Без этого считать нельзя."""
    key = bytes(range(32))
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    got = CTR(key, b"\x00" * 16)._block(pt).hex()
    if got != "8ea2b7ca516745bfeafc49904b496089":
        raise RuntimeError("AES-256 сломан: %s" % got)
    key2 = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    iv2 = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
    pt2 = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    got2 = CTR(key2, iv2).crypt(pt2).hex()
    if got2 != "601ec313775789a5b7a7f504bbf3d228":
        raise RuntimeError("AES-CTR сломан: %s" % got2)
    return True


self_test()


# --------------------------------------------------------------------------- #
#  Секрет и рукопожатие
# --------------------------------------------------------------------------- #
def parse_secret(hex_secret):
    """Секрет -> {'mode': 'tls'|'dd'|'plain', 'key': bytes, 'domain': str}."""
    s = (hex_secret or "").strip().lower()
    if len(s) >= 34 and s.startswith("ee"):
        return {"mode": "tls",
                "key": bytes.fromhex(s[2:34]),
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


# --------------------------------------------------------------------------- #
#  Классификация сетевых ошибок
# --------------------------------------------------------------------------- #
# ENETUNREACH/EHOSTUNREACH (Linux) и их аналоги в Winsock.
NET_UNREACHABLE_ERRNOS = {101, 113, 10051, 10065}
TIMEOUT_ERRNOS = {110, 10060}


def _classify_connect_error(exc):
    if isinstance(exc, socket.gaierror):
        return "dns_fail", str(exc)
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "connect_timeout", "timeout"
    if isinstance(exc, ConnectionRefusedError):
        return "refused", "connection refused"
    errno = getattr(exc, "errno", None)
    if errno in NET_UNREACHABLE_ERRNOS:
        return "net_unreachable", "network/host unreachable (errno=%s)" % errno
    if errno in TIMEOUT_ERRNOS:
        return "connect_timeout", "timeout (errno=%s)" % errno
    return "connect_error", "%s: %s" % (type(exc).__name__, exc)


def _attempts_for(info):
    if info["mode"] == "tls":
        return [("tls", lambda s: via_tls(s, info["key"], info["domain"]))]
    if info["mode"] == "dd":
        return [("dd", lambda s: via_server(s, info["key"], "dd", TAG_SECURE)),
                ("abridged", lambda s: via_server(s, info["key"], "abridged", TAG_ABRIDGED))]
    return [("abridged", lambda s: via_server(s, info["key"], "abridged", TAG_ABRIDGED)),
            ("intermediate", lambda s: via_server(s, info["key"], "intermediate", TAG_INTERMEDIATE)),
            ("dd", lambda s: via_server(s, info["key"], "dd", TAG_SECURE))]


def probe(host, port, secret_hex, tcp_timeout=5.0, mt_timeout=8.0):
    """Проверяет одну цель. Никогда не бросает сетевых исключений."""
    try:
        info = parse_secret(secret_hex)
    except Exception as exc:  # noqa: BLE001 - битый секрет не должен ронять прогон
        return ProbeResult(False, False, None, None, "bad_secret", str(exc))

    started = time.perf_counter()
    try:
        sock = socket.create_connection((host, port), timeout=tcp_timeout)
    except Exception as exc:  # noqa: BLE001
        kind, detail = _classify_connect_error(exc)
        return ProbeResult(False, False, None, None, kind, detail)

    tcp_ms = int(round((time.perf_counter() - started) * 1000))
    attempts = _attempts_for(info)
    last_kind, last_detail = "handshake", "no handshake"

    for index, (mode, fn) in enumerate(attempts):
        if index > 0:
            try:
                sock = socket.create_connection((host, port), timeout=tcp_timeout)
            except Exception as exc:  # noqa: BLE001
                last_kind, last_detail = _classify_connect_error(exc)
                continue
        try:
            sock.settimeout(mt_timeout)
            if fn(sock):
                return ProbeResult(True, True, mode, tcp_ms, None, None)
            last_kind, last_detail = "handshake", "unexpected answer from %s" % mode
        except (socket.timeout, TimeoutError):
            last_kind, last_detail = "no_respq", "timeout waiting for %s" % mode
        except ConnectionError as exc:
            last_kind, last_detail = "handshake", "%s: %s" % (mode, exc)
        except OSError as exc:
            last_kind, last_detail = "handshake", "%s: %s" % (mode, exc)
        finally:
            try:
                sock.close()
            except OSError:
                pass

    return ProbeResult(False, True, None, tcp_ms, last_kind, last_detail)
