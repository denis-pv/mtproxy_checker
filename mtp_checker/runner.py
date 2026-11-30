"""Полный прогон, обход кладбища, обновление источников и сид из v3.

Рейтинг меняет только полный прогон. Наблюдения сначала собираются в память и пишутся
одной пачкой: так прерванный прогон не оставляет «половинчатых» изменений, а всё
сохранённое по прерыванию помечается partial=1 (диагностика).
"""

import os
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import config as config_mod
from . import controls, netlists, probe as probe_mod, rating
from . import store as store_mod

# Отказ цели: наблюдение идёт в рейтинг как минус.
FAIL_KINDS = frozenset({"refused", "handshake", "no_respq", "connect_timeout"})
# Неизвестно, кто виноват: пропускаем, рейтинг не трогаем.
SKIP_KINDS = frozenset({"net_unreachable", "dns_fail"})


def _resolve(server, cache):
    if server in cache:
        return cache[server]
    try:
        ip = socket.gethostbyname(server)
    except OSError:
        ip = None
    cache[server] = ip
    return ip


def _check_target(target, cfg, probe_fn, cache):
    ip = _resolve(target["server"], cache)
    if ip is None:
        return target, probe_mod.ProbeResult(False, False, None, None, "dns_fail", "dns"), None
    result = probe_fn(ip, int(target["port"]), target["secret"],
                      cfg["tcp_timeout"], cfg["mt_timeout"])
    return target, result, ip


def _record(store, cfg, run_id, results, now, partial, reason):
    half_life = rating.half_life_seconds(cfg)
    ok = fail = excluded = skipped = 0
    for target, result, ip in results:
        # IP пишем и при провале: он нужен для --uniq-ip, даже если цель мертва.
        store.set_checked_ip(target["id"], ip)
        if result.ok:
            store.record(run_id, target["id"], now, True, half_life, partial=partial,
                         reason=reason, tcp_ok=True, mode=result.mode, tcp_ms=result.tcp_ms)
            ok += 1
        elif result.error in FAIL_KINDS:
            store.record(run_id, target["id"], now, False, half_life, partial=partial,
                         reason=reason, tcp_ok=result.tcp_ok, error_kind=result.error,
                         tcp_ms=result.tcp_ms)
            fail += 1
        else:
            excluded += 1
    return {"checked": ok + fail, "ok": ok, "fail": fail, "excluded": excluded, "skipped": skipped}


def run_full(cfg, store, now, probe_fn=None, connect=None, clock=time.monotonic,
             console=print, trial=0, cemetery=True):
    """Полный прогон активных целей. Возвращает статистику прогона."""
    probe_fn = probe_fn or probe_mod.probe
    stats = {"status": "ok", "run_id": None, "checked": 0, "ok": 0, "fail": 0,
             "excluded": 0, "aborted": False, "cemetery_ok": 0}

    targets = list(store.list_targets(state="active"))
    if trial:
        targets = targets[:int(trial)]
    if not targets:
        console("нет активных целей для проверки")
        stats["status"] = "empty"
        return stats

    pre = controls.preflight(cfg["control_targets"], cfg["control_timeout"], connect)
    if not pre["ok"]:
        console("pre-flight: контрольные цели не ответили — прогон отменён, рейтинг не тронут")
        stats["status"] = "network_down"
        return stats
    if pre["alive"] < len(cfg["control_targets"]):
        console("pre-flight: часть контрольных целей не ответила (%d из %d)"
                % (pre["alive"], len(cfg["control_targets"])))

    selection = "trial" if trial else "full"
    run_id = store.create_run(now, selection=selection,
                              args={"trial": int(trial or 0), "threads": cfg["threads"]})
    stats["run_id"] = run_id

    watchdog = controls.Watchdog(cfg["control_targets"], cfg["control_timeout"],
                                 cfg["watchdog_every_checks"], cfg["watchdog_every_sec"],
                                 connect, clock)
    results = []
    cache = {}
    aborted = False
    total = len(targets)
    console("проверка %d целей (%d потоков, таймауты %.1f/%.1f с)..."
            % (total, cfg["threads"], cfg["tcp_timeout"], cfg["mt_timeout"]))

    pool = ThreadPoolExecutor(max_workers=cfg["threads"])
    futures = {pool.submit(_check_target, target, cfg, probe_fn, cache): target
               for target in targets}
    try:
        for future in as_completed(futures):
            try:
                results.append(future.result())
            except Exception as exc:  # noqa: BLE001 - поток не должен ронять прогон
                results.append((futures[future],
                                probe_mod.ProbeResult(False, False, None, None, "error", str(exc)),
                                None))
            if watchdog.tick(len(results)):
                aborted = True
                for pending in futures:
                    pending.cancel()
                break
    except KeyboardInterrupt:
        for pending in futures:
            pending.cancel()
        counts = _record(store, cfg, run_id, results, now, partial=1, reason="interrupted")
        store.finish_run(run_id, "interrupted", checked=counts["checked"],
                         ok_count=counts["ok"], fail_count=counts["fail"],
                         excluded=counts["excluded"], now=now)
        console("прервано: записано %d наблюдений как диагностика" % counts["checked"])
        stats.update(counts, status="interrupted", aborted=True)
        raise
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    if aborted:
        counts = _record(store, cfg, run_id, results, now, partial=1, reason="aborted_network")
        store.finish_run(run_id, "aborted_network", checked=counts["checked"],
                         ok_count=counts["ok"], fail_count=counts["fail"],
                         excluded=counts["excluded"], now=now)
        console("прогон прерван: канал недоступен, статистика не применена")
        stats.update(counts, status="aborted_network", aborted=True)
        return stats

    if trial:
        counts = _record(store, cfg, run_id, results, now, partial=1, reason="trial")
        store.finish_run(run_id, "trial", checked=counts["checked"], ok_count=counts["ok"],
                         fail_count=counts["fail"], excluded=counts["excluded"], now=now)
        console("trial: проверено %d, ответили %d (рейтинг не изменён)"
                % (counts["checked"], counts["ok"]))
        stats.update(counts, status="trial")
        return stats

    counts = _record(store, cfg, run_id, results, now, partial=0, reason="scheduled")
    stats.update(counts)

    slept = _maintain_dormant(cfg, store, now, console)
    if cemetery and cfg["dormant_batch"] > 0:
        cem = run_cemetery(cfg, store, now, run_id, probe_fn, connect, clock, console, cache)
        stats["cemetery_ok"] = cem["ok"]

    store.finish_run(run_id, "ok", checked=counts["checked"], ok_count=counts["ok"],
                     fail_count=counts["fail"], excluded=counts["excluded"], now=now)
    console("прогон #%d: проверено %d, ответили %d, не ответили %d, пропущено %d, уснуло %d"
            % (run_id, counts["checked"], counts["ok"], counts["fail"],
               counts["excluded"], slept))
    if counts["checked"] and counts["ok"] == 0:
        console("внимание: массовый провал (0 ответов при живом контроле) — результат применён")
    return stats


def _maintain_dormant(cfg, store, now, console):
    slept = 0
    for target in store.list_targets(state="active"):
        fresh = store.get_target(target["id"])
        if fresh is None:
            continue
        if fresh["streak_fail"] >= cfg["dormant_fail_streak"]:
            store.set_state(fresh["id"], "dormant", "many_fails", now)
            slept += 1
            continue
        state = store.get_state(fresh["id"])
        if state is None or not state["last_ok"] or state["n_eff"] < 3:
            continue
        if now - state["last_ok"] > cfg["dormant_no_success_days"] * 86400:
            store.set_state(fresh["id"], "dormant", "no_success", now)
            slept += 1
    return slept


def run_cemetery(cfg, store, now, run_id, probe_fn, connect=None, clock=time.monotonic,
                 console=print, cache=None):
    """Проверяет несколько самых давних dormant; успех будит цель новым эпизодом."""
    batch = int(cfg["dormant_batch"])
    if batch <= 0:
        return {"ok": 0, "fail": 0}
    rows = store.dormant_candidates(batch)
    if not rows:
        return {"ok": 0, "fail": 0}
    cache = cache if cache is not None else {}
    half_life = rating.half_life_seconds(cfg)
    ok = fail = 0
    for row in rows:
        target, result, ip = _check_target(row, cfg, probe_fn, cache)
        if result.ok:
            store.set_state(row["id"], "active", "cemetery", now, revived=True)
            store.record(run_id, row["id"], now, True, half_life, reason="cemetery",
                         tcp_ok=True, mode=result.mode, tcp_ms=result.tcp_ms)
            store.set_checked_ip(row["id"], ip)
            console("  кладбище: ожил %s:%s" % (row["server"], row["port"]))
            ok += 1
        elif result.error in FAIL_KINDS:
            store.record(run_id, row["id"], now, False, half_life, partial=1,
                         reason="cemetery", tcp_ok=result.tcp_ok,
                         error_kind=result.error, tcp_ms=result.tcp_ms)
            store.set_checked_ip(row["id"], ip)
            fail += 1
    return {"ok": ok, "fail": fail}


def update_sources(cfg, store, now, fetch_fn=None, console=print):
    """Скачивает источники, добавляет новые цели, отмечает пропавшие."""
    fetch_fn = fetch_fn or netlists.fetch
    console("обновление списков...")
    records, seen = [], set()
    for url in cfg["sources"]:
        try:
            text = fetch_fn(url)
        except Exception as exc:  # noqa: BLE001 - источник может быть недоступен
            console("  источник недоступен: %s (%s)" % (url, type(exc).__name__))
            continue
        unique = []
        for record in netlists.parse_text(text):
            key = (record["server"], record["port"], record["secret"])
            if key in seen:
                continue
            seen.add(key)
            unique.append(record)
        records.extend(unique)
        console("  %4d записей — %s" % (len(unique), url))

    if not records:
        console("источники не дали записей, база не изменена")
        return {"added": 0, "revived": 0, "absent": 0, "seen": 0}

    added = revived = absent = 0
    present = set()
    for record in records:
        present.add(netlists.identity_of(record))
        existing = store.find_target(record["server"], record["port"], record["secret"])
        if existing is None:
            store.add_target(record["server"], record["port"], record["secret"], now)
            added += 1
            continue
        was_absent = existing["absent_since"] is not None
        store.touch_seen(existing["id"], now)
        if was_absent and existing["state"] == "dormant":
            store.set_state(existing["id"], "active", "reappear", now, revived=True)
            revived += 1

    for target in store.list_targets():
        ident = store_mod.identity_for(target["server"], target["port"], target["secret"])
        if ident not in present and target["absent_since"] is None:
            store.mark_absent(target["id"], now)
            absent += 1

    console("  добавлено %d, вернулось %d, отмечено отсутствующими %d"
            % (added, revived, absent))
    return {"added": added, "revived": revived, "absent": absent, "seen": len(present)}


def maintain_absent(cfg, store, now):
    """absent дольше absent_to_dormant_days -> dormant."""
    limit = cfg["absent_to_dormant_days"] * 86400
    slept = 0
    for target in store.list_targets(state="active"):
        if target["absent_since"] and now - target["absent_since"] > limit:
            store.set_state(target["id"], "dormant", "absent", now)
            slept += 1
    return slept


def seed_from_v3(cfg, store, now, console=print, path=None):
    """Первичный сид истории из mtproxy3_ok.txt (один прогон, вес 0.5)."""
    if not cfg.get("seed_from_v3"):
        return 0
    if store.count_observations() > 0:
        return 0
    if path is None:
        path = os.path.abspath(os.path.join(config_mod.PROJECT_DIR, "..",
                                            "mtproxy_checker3", "mtproxy3_ok.txt"))
    if not os.path.exists(path):
        console("сид: файл %s не найден, пропускаю" % path)
        return 0
    with open(path, encoding="utf-8") as fh:
        records = netlists.parse_text(fh.read())
    if not records:
        return 0
    mtime = os.path.getmtime(path)
    run_id = store.create_run(mtime, selection="seed", args={"seed": path})
    half_life = rating.half_life_seconds(cfg)
    for record in records:
        target_id, _ = store.add_target(record["server"], record["port"], record["secret"], mtime)
        store.record(run_id, target_id, mtime, True, half_life, reason="seed", weight=0.5)
    store.finish_run(run_id, "ok", checked=len(records), ok_count=len(records), now=mtime)
    console("сид: %d прокси из %s" % (len(records), path))
    return len(records)
