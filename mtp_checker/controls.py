"""Контроль канала: pre-flight перед прогоном и watchdog по ходу.

Проверка — обычный TCP-коннект к контрольной цели на том же маршруте по умолчанию,
что и у чекера. Протокол цели не важен: нужен только факт «сеть жива».
"""

import socket
import time

FAIL_KIND = "control_fail"


def check_endpoint(host, port, timeout=5.0, connect=None):
    """True, если TCP-коннект к host:port установился."""
    connect = connect or socket.create_connection
    sock = None
    try:
        sock = connect((host, int(port)), timeout)
        return True
    except OSError:
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def preflight(targets, timeout=5.0, connect=None):
    """Проверяет все контрольные цели. ok=True, если ответила хотя бы одна."""
    results = [(target, check_endpoint(target[0], target[1], timeout, connect))
               for target in (targets or [])]
    alive = [target for target, ok in results if ok]
    return {"ok": bool(alive), "results": results, "alive": len(alive)}


class Watchdog:
    """Периодическая проверка канала; два провала подряд -> пора прерывать прогон."""

    def __init__(self, targets, timeout=5.0, every_checks=50, every_sec=60.0,
                 connect=None, clock=time.monotonic):
        self.targets = list(targets or [])
        self.timeout = timeout
        self.every_checks = max(1, int(every_checks))
        self.every_sec = max(0.0, float(every_sec))
        self.connect = connect
        self.clock = clock
        self.last_checks = 0
        self.last_ts = clock()
        self.failures = 0

    def _due(self, checks_done):
        if not self.targets:
            return False
        if checks_done - self.last_checks >= self.every_checks:
            return True
        return (self.clock() - self.last_ts) >= self.every_sec

    def tick(self, checks_done, force=False):
        """True, если канал считается упавшим (прогон надо прервать)."""
        if not self._due(checks_done) and not force:
            return False
        result = preflight(self.targets, self.timeout, self.connect)
        self.last_checks = checks_done
        self.last_ts = self.clock()
        if result["ok"]:
            self.failures = 0
        else:
            self.failures += 1
        return self.failures >= 2
