"""CLI mtproxy_checker4."""

import argparse
import json
import os
import time

from . import __version__, config as config_mod, netlists, probe as probe_mod, rating, runner
from . import store as store_mod

DEFAULT_DB = "data/mtproxy.db"
REPORT_WIDTH = 108


# --------------------------------------------------------------------------- #
#  helpers
# --------------------------------------------------------------------------- #
def db_path(args):
    if args.db:
        return args.db
    return os.path.join(config_mod.PROJECT_DIR, DEFAULT_DB)


def open_store(args, must_exist=False):
    path = db_path(args)
    if must_exist and not os.path.exists(path):
        print("база не найдена: %s" % path)
        print("сначала нужен полный прогон: py -m mtproxy_checker4")
        raise SystemExit(2)
    return store_mod.Store(path)


def human_age(ts, now):
    if not ts:
        return "—"
    delta = max(0, int(now - ts))
    if delta < 60:
        return "%ds" % delta
    if delta < 3600:
        return "%dm" % (delta // 60)
    if delta < 86400:
        return "%dh" % (delta // 3600)
    return "%dd" % (delta // 86400)


def _threads(cfg, args):
    if getattr(args, "threads", None):
        cfg["threads"] = max(1, int(args.threads))
    return cfg


# --------------------------------------------------------------------------- #
#  run / check / update
# --------------------------------------------------------------------------- #
def cmd_run(args):
    cfg = _threads(config_mod.load_config(args.config), args)
    store = open_store(args, must_exist=False)
    now = time.time()
    try:
        runner.seed_from_v3(cfg, store, now)
        runner.update_sources(cfg, store, now)
        runner.maintain_absent(cfg, store, now)
        stats = runner.run_full(cfg, store, now, trial=args.trial or 0)
        if stats["status"] == "network_down":
            return 3
        if stats["status"] == "ok" and stats["checked"]:
            print("подсказка: списки — "
                  "py -m mtproxy_checker4 report --live --out mtproxy_ok.txt | --mikrotik")
        return 0
    finally:
        store.close()


def cmd_check(args):
    cfg = _threads(config_mod.load_config(args.config), args)
    store = open_store(args, must_exist=False)
    try:
        stats = runner.run_full(cfg, store, time.time(), trial=args.trial or 0)
        return 3 if stats["status"] == "network_down" else 0
    finally:
        store.close()


def cmd_update(args):
    cfg = config_mod.load_config(args.config)
    store = open_store(args, must_exist=False)
    now = time.time()
    try:
        runner.seed_from_v3(cfg, store, now)
        runner.update_sources(cfg, store, now)
        slept = runner.maintain_absent(cfg, store, now)
        print("итого целей в базе: %d (уснуло отсутствующих: %d)"
              % (len(store.list_targets()), slept))
        return 0
    finally:
        store.close()


def cmd_probe(args):
    cfg = config_mod.load_config(args.config)
    store = open_store(args, must_exist=False)
    now = time.time()
    try:
        targets = []
        if args.target:
            record = netlists.parse_line(args.target)
            if record is None:
                print("не понял цель: %r (нужен t.me-ссылка или host:port:secret)" % args.target)
                return 2
            row = store.find_target(record["server"], record["port"], record["secret"])
            if row is not None:
                targets = [row]
            else:
                targets = [{"id": None, "server": record["server"],
                            "port": record["port"], "secret": record["secret"]}]
        else:
            rows, _info = _select_rows(store, args, cfg, now, live=True, top=args.top or 5)
            targets = [item["row"] for item in rows]
        if not targets:
            print("нечего проверять")
            return 2
        for target in targets:
            result = runner._check_target(target, cfg, probe_mod.probe, {})[1]
            label = "%s:%s" % (target["server"], target["port"])
            print("%-45s %s  mode=%s tcp=%s ms%s" % (
                label, "OK" if result.ok else "FAIL", result.mode or "—",
                result.tcp_ms if result.tcp_ms is not None else "—",
                "" if result.ok else "  (%s)" % (result.error or "?")))
        return 0
    finally:
        store.close()


def cmd_probe_dormant(args):
    cfg = config_mod.load_config(args.config)
    store = open_store(args, must_exist=True)
    now = time.time()
    try:
        run_id = store.create_run(now, selection="cemetery", args={"limit": args.limit})
        saved = cfg["dormant_batch"]
        cfg["dormant_batch"] = max(1, int(args.limit))
        try:
            cem = runner.run_cemetery(cfg, store, now, run_id, probe_mod.probe, console=print)
        finally:
            cfg["dormant_batch"] = saved
        store.finish_run(run_id, "ok", checked=cem["ok"] + cem["fail"],
                         ok_count=cem["ok"], fail_count=cem["fail"], now=now)
        print("кладбище: проверено %d, ожило %d" % (cem["ok"] + cem["fail"], cem["ok"]))
        return 0
    finally:
        store.close()


# --------------------------------------------------------------------------- #
#  выборка и отчёт
# --------------------------------------------------------------------------- #
def _select_rows(store, args, cfg, now, live=None, top=None):
    rows = store.conn.execute(
        "SELECT t.id, t.server, t.port, t.secret, t.identity, t.state, t.episode,"
        " t.try_total, t.ok_total, t.streak_ok, t.streak_fail, t.checked_ip,"
        " s.a, s.b, s.t_last, s.last_check, s.last_ok, s.last_fail, s.lat_ewma"
        " FROM targets t LEFT JOIN state s ON s.target_id = t.id ORDER BY t.id"
    ).fetchall()

    live = args.live if live is None else live
    top = args.top if top is None else top
    bottom = getattr(args, "bottom", None)

    include_all = getattr(args, "all", False)
    include_dormant = getattr(args, "include_dormant", False)
    min_eff = getattr(args, "min_eff", None)
    min_eff = float(cfg["min_eff"]) if min_eff is None else float(min_eff)
    r_min = getattr(args, "rating_min", None)
    r_max = getattr(args, "rating_max", None)
    uniq_ip = bool(getattr(args, "uniq_ip", False))

    # min_eff — порог уверенности для топа и экспорта; полный список показываем целиком.
    apply_min_eff = getattr(args, "apply_min_eff", None)
    if apply_min_eff is None:
        apply_min_eff = bool(top or bottom or live or getattr(args, "out", None)
                             or getattr(args, "mikrotik", False))

    hidden = 0
    items = []
    for row in rows:
        if not include_all and not include_dormant and row["state"] != "active":
            continue
        if row["a"] is None:
            value, n_eff, score = 0.5, 0.0, 0.5
        else:
            state = rating.RatingState(float(row["a"]), float(row["b"]),
                                       float(row["t_last"] or 0.0))
            value, n_eff, score = rating.display(state, now, rating.half_life_seconds(cfg))
        if apply_min_eff and n_eff < min_eff:
            hidden += 1
            continue
        if live:
            is_live = row["last_ok"] is not None and (
                row["last_fail"] is None or row["last_ok"] > row["last_fail"])
            if not is_live:
                continue
        if r_min is not None and value < r_min:
            continue
        if r_max is not None and value > r_max:
            continue
        items.append({"row": row, "rating": value, "n_eff": n_eff, "score": score,
                      "latency": row["lat_ewma"],
                      "last_ok": row["last_ok"], "last_fail": row["last_fail"]})

    by = getattr(args, "by", "rating")
    uniq_no_ip = uniq_dups = uniq_ips = 0
    had_ip = sum(1 for item in items if item["row"]["checked_ip"])

    def sort_key(item):
        primary = item["score"] if by == "score" else item["rating"]
        latency = item["latency"] if item["latency"] is not None else float("inf")
        return (-primary, -item["n_eff"], latency, item["row"]["server"], item["row"]["port"])

    items.sort(key=sort_key)

    if uniq_ip:
        chosen, seen = [], set()
        for item in items:
            ip = item["row"]["checked_ip"]
            if not ip:
                uniq_no_ip += 1
                continue
            if ip in seen:
                uniq_dups += 1
                continue
            seen.add(ip)
            chosen.append(item)
        items = chosen
        uniq_ips = len(seen)

    if bottom:
        items = list(reversed(items))[:int(bottom)]
    elif top:
        items = items[:int(top)]

    info = {"min_eff": min_eff, "hidden": hidden, "apply_min_eff": apply_min_eff,
            "uniq_ip": uniq_ip, "uniq_no_ip": uniq_no_ip, "uniq_dups": uniq_dups,
            "uniq_ips": uniq_ips, "with_ip": had_ip, "total": len(items)}
    return items, info


def _slug(args, live, top, bottom):
    parts = []
    if live:
        parts.append("live")
    if getattr(args, "uniq_ip", False):
        parts.append("uniqip")
    if getattr(args, "all", False):
        parts.append("all")
    elif getattr(args, "include_dormant", False):
        parts.append("dorm")
    if getattr(args, "rating_min", None) is not None:
        parts.append("rmin%g" % args.rating_min)
    if getattr(args, "rating_max", None) is not None:
        parts.append("rmax%g" % args.rating_max)
    if top:
        parts.append("top%d" % top)
    if bottom:
        parts.append("bottom%d" % bottom)
    return "_".join(parts) if parts else "all"


def _write_out(path, rows):
    if not path.lower().endswith(".txt"):
        print("--out поддерживает только .txt (JSON/CSV не поддерживаются)")
        return False
    with open(path, "w", encoding="utf-8", newline="\r\n") as fh:
        for item in rows:
            row = item["row"]
            fh.write("https://t.me/proxy?server=%s&port=%s&secret=%s\n"
                     % (row["server"], row["port"], row["secret"]))
    print("out: %s — %d строк" % (path, len(rows)))
    return True


def _selection_label(args, live, top, bottom):
    parts = []
    if live:
        parts.append("live")
    if getattr(args, "uniq_ip", False):
        parts.append("uniq-ip")
    if top:
        parts.append("top %d" % top)
    if bottom:
        parts.append("bottom %d" % bottom)
    if getattr(args, "rating_min", None) is not None:
        parts.append("rating >= %g" % args.rating_min)
    if getattr(args, "rating_max", None) is not None:
        parts.append("rating <= %g" % args.rating_max)
    if getattr(args, "include_dormant", False):
        parts.append("+dormant")
    if getattr(args, "all", False):
        parts.append("all states")
    return ", ".join(parts) if parts else "all active"


def _write_mikrotik(path, rows, cfg, args, live, slug, last_run, now):
    ips = []
    seen = set()
    for item in rows:
        ip = item["row"]["checked_ip"]
        if ip and ip not in seen:
            seen.add(ip)
            ips.append(ip)
    with open(path, "w", encoding="utf-8", newline="\r\n") as fh:
        fh.write("# mtproxy_checker4 | selection: %s\n" % slug)
        if getattr(args, "uniq_ip", False):
            fh.write("# one per IP (best target per checked_ip)\n")
        if last_run is not None:
            when = last_run["finished_at"] or last_run["started_at"]
            fh.write("# run #%d (%s ago), checked %d, ok %d\n"
                     % (last_run["id"], human_age(when, now), last_run["checked"],
                        last_run["ok_count"]))
            if now - when > cfg["stale_warn_hours"] * 3600:
                fh.write("# warning: данные старше %g ч\n" % cfg["stale_warn_hours"])
        fh.write("# targets %d, unique IP %d\n" % (len(rows), len(ips)))
        for ip in ips:
            fh.write(ip + "\n")
        fh.write("\n# MikroTik: paste into terminal\n")
        for ip in ips:
            fh.write('/ip route add dst-address=%s/32 gateway=%s comment="%s"\n'
                     % (ip, cfg["route_interface"], cfg["route_comment"]))
    print("mikrotik: %s — %d целей, %d уникальных IP" % (path, len(rows), len(ips)))
    if not live:
        print("внимание: экспорт без --live — в файле могут быть неживые IP")
    return True


def cmd_report(args):
    cfg = config_mod.load_config(args.config)
    store = open_store(args, must_exist=True)
    now = time.time()
    try:
        rows, info = _select_rows(store, args, cfg, now)
        min_eff = info["min_eff"]
        hidden = info["hidden"]
        apply_min_eff = info["apply_min_eff"]
        uniq = info["uniq_ip"]
        top = getattr(args, "top", None)
        bottom = getattr(args, "bottom", None)
        slug = _slug(args, args.live, top, bottom)

        print("mtproxy_checker4 — report")
        print("=" * REPORT_WIDTH)
        print("selection : %s (by %s%s)"
              % (_selection_label(args, args.live, top, bottom), args.by,
                 (", min_eff=%g" % min_eff) if apply_min_eff else ""))
        last = store.last_run()
        if last is not None:
            when = last["finished_at"] or last["started_at"]
            print("data      : run #%d (%s), checked %d, ok %d, fail %d"
                  % (last["id"], human_age(when, now), last["checked"],
                     last["ok_count"], last["fail_count"]))
            if now - when > cfg["stale_warn_hours"] * 3600:
                print("внимание   : данные старше %g ч" % cfg["stale_warn_hours"])
        else:
            print("data      : прогонов ещё не было")
        print("=" * REPORT_WIDTH)
        if uniq:
            print(" #  rating  n_eff   ok/try   ok%   ep  last_ok  ip               id")
        else:
            print(" #  rating  n_eff   ok/try   ok%   ep  last_ok  id")
        print("-" * REPORT_WIDTH)
        display = rows
        limit = getattr(args, "limit", None)
        if not top and not bottom:
            cap = 50 if limit is None else int(limit)
            if cap:
                display = rows[:cap]
        for index, item in enumerate(display, 1):
            row = item["row"]
            ok_pct = (100.0 * row["ok_total"] / row["try_total"]) if row["try_total"] else 0.0
            short_id = "%s:%s:%s" % (row["server"], row["port"], row["secret"][:8])
            if uniq:
                print("%2d   %.2f  %5.1f  %4d/%-4d %5.1f   %d  %7s  %-15s  %s" % (
                    index, item["rating"], item["n_eff"], row["ok_total"], row["try_total"],
                    ok_pct, row["episode"], human_age(item["last_ok"], now),
                    row["checked_ip"] or "—", short_id))
            else:
                print("%2d   %.2f  %5.1f  %4d/%-4d %5.1f   %d  %7s  %s" % (
                    index, item["rating"], item["n_eff"], row["ok_total"], row["try_total"],
                    ok_pct, row["episode"], human_age(item["last_ok"], now), short_id))
        print("-" * REPORT_WIDTH)
        if len(display) < len(rows):
            print("показано %d из %d (--limit 0 — все, --top N — лучшие)"
                  % (len(display), len(rows)))
        else:
            print("показано %d, min_eff=%g" % (len(rows), min_eff))
        if uniq:
            print("уникальных IP: %d, отброшено дублей IP: %d, без IP: %d"
                  % (info["uniq_ips"], info["uniq_dups"], info["uniq_no_ip"]))
        if hidden:
            print("скрыто %d целей с n_eff < %g (для полного списка: --min-eff 0)"
                  % (hidden, min_eff))
        if not rows and hidden:
            print("нет целей с достаточной уверенностью: нужен полный прогон "
                  "(py -m mtproxy_checker4 check) или --min-eff 0")

        if args.out:
            path = args.out
            if getattr(args, "mikrotik", False):
                print("--out и --mikrotik вместе пока не поддерживаются")
                return 2
            if not _write_out(path, rows):
                return 2
        if getattr(args, "mikrotik", False):
            path = os.path.join(config_mod.PROJECT_DIR, "mtproxy_ips_%s.txt" % slug)
            _write_mikrotik(path, rows, cfg, args, args.live, slug, last, now)
        return 0
    finally:
        store.close()


# --------------------------------------------------------------------------- #
#  diff / history / prune / rebuild
# --------------------------------------------------------------------------- #
def cmd_diff(args):
    cfg = config_mod.load_config(args.config)
    store = open_store(args, must_exist=True)
    try:
        runs = store.conn.execute(
            "SELECT * FROM runs WHERE status = 'ok' AND selection IN ('full','seed')"
            " ORDER BY id DESC LIMIT 2").fetchall()
        if len(runs) < 2:
            print("нужно хотя бы два полных прогона")
            return 2
        latest, previous = runs[0], runs[1]

        def snapshot(run_id):
            data = {}
            for obs in store.conn.execute(
                    "SELECT target_id, ok FROM observations WHERE run_id = ? AND partial = 0"
                    " ORDER BY id", (run_id,)):
                data[int(obs["target_id"])] = bool(obs["ok"])
            return data

        new, old = snapshot(latest["id"]), snapshot(previous["id"])
        revived = [tid for tid in new if new[tid] and tid in old and not old[tid]]
        died = [tid for tid in new if not new[tid] and tid in old and old[tid]]
        added = [tid for tid in new if tid not in old]

        def label(tid):
            row = store.get_target(tid)
            return "%s:%s" % (row["server"], row["port"])

        print("diff: run #%d -> #%d (проверено %d из %d)"
              % (previous["id"], latest["id"], len(new), len(store.list_targets())))
        for title, ids in (("новые", added), ("ожили", revived), ("умерли", died)):
            print("\n%s: %d" % (title, len(ids)))
            for tid in ids[:20]:
                print("  " + label(tid))
        return 0
    finally:
        store.close()


def cmd_history(args):
    cfg = config_mod.load_config(args.config)
    store = open_store(args, must_exist=True)
    try:
        target = None
        if args.target.isdigit():
            target = store.get_target(int(args.target))
        else:
            record = netlists.parse_line(args.target)
            if record:
                target = store.find_target(record["server"], record["port"], record["secret"])
        if target is None:
            print("цель не найдена: %s" % args.target)
            return 2
        observations = store.conn.execute(
            "SELECT * FROM observations WHERE target_id = ? ORDER BY ts, id",
            (target["id"],)).fetchall()
        state = store.get_state(target["id"])
        print("%s:%s:%s" % (target["server"], target["port"], target["secret"][:8]))
        print("state=%s, эпизод %d, ok/try=%d/%d"
              % (target["state"], target["episode"], target["ok_total"], target["try_total"]))
        if state is not None:
            print("rating=%.2f, n_eff=%.1f" % (state["rating"], state["n_eff"]))
        print("-" * 72)
        for obs in observations:
            print("%s  %s  ep%d  %-10s %s" % (
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(obs["ts"])),
                "ok  " if obs["ok"] else "fail", obs["episode"],
                obs["mode"] or "—",
                ("partial " if obs["partial"] else "") + (obs["error_kind"] or "")))
        return 0
    finally:
        store.close()


def cmd_prune(args):
    cfg = config_mod.load_config(args.config)
    store = open_store(args, must_exist=True)
    now = time.time()
    try:
        if args.archive:
            limit = args.archive * 86400
            rows = []
            for target in store.list_targets():
                if target["state"] != "dormant":
                    continue
                since = target["dormant_since"] or target["absent_since"]
                if since and now - since > limit:
                    rows.append(target)
            print("архив: под выгрузку %d целей%s"
                  % (len(rows), " (dry-run)" if args.dry_run else ""))
            if rows and not args.dry_run:
                path = os.path.join(config_mod.PROJECT_DIR, "archive.jsonl")
                with open(path, "a", encoding="utf-8") as fh:
                    for target in rows:
                        payload = dict(target)
                        payload["archived_at"] = now
                        fh.write(json.dumps(payload, ensure_ascii=False) + "\n")
                        store.set_state(target["id"], "archived", "archive", now)
                print("добавлено в %s" % path)
        if args.compact:
            limit = int(args.compact)
            targets = store.conn.execute(
                "SELECT t.id, COUNT(o.id) AS n FROM targets t JOIN observations o"
                " ON o.target_id = t.id AND o.partial = 0 GROUP BY t.id HAVING n > ?",
                (limit,)).fetchall()
            print("сжатие: целей с историей > %d: %d%s"
                  % (limit, len(targets), " (dry-run)" if args.dry_run else ""))
            if not args.dry_run:
                for target in targets:
                    ids = [row["id"] for row in store.conn.execute(
                        "SELECT id FROM observations WHERE target_id = ? AND partial = 0"
                        " ORDER BY ts, id", (target["id"],))]
                    drop = ids[:-limit]
                    with store.conn:
                        store.conn.executemany("DELETE FROM observations WHERE id = ?",
                                               [(item,) for item in drop])
                print("история сжата, rebuild не требуется (state не менялся)")
        return 0
    finally:
        store.close()


def cmd_rebuild(args):
    cfg = config_mod.load_config(args.config)
    store = open_store(args, must_exist=True)
    try:
        count = store.rebuild(rating.half_life_seconds(cfg))
        print("rebuild: пересчитано наблюдений %d, целей в базе %d"
              % (count, len(store.list_targets())))
        return 0
    finally:
        store.close()


# --------------------------------------------------------------------------- #
#  parser
# --------------------------------------------------------------------------- #
def build_parser():
    parser = argparse.ArgumentParser(
        prog="mtproxy_checker4",
        description="Чекер MTProto-прокси с историей и рейтингом доступности",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Примеры:
  py -m mtproxy_checker4                      источники + полный прогон + кладбище
  py -m mtproxy_checker4 check                полный прогон по базе, без источников
  py -m mtproxy_checker4 update               только обновить списки
  py -m mtproxy_checker4 report --top 10      топ-10 по рейтингу
  py -m mtproxy_checker4 report --live --out mtproxy_ok.txt
  py -m mtproxy_checker4 report --top 10 --live --mikrotik
  py -m mtproxy_checker4 rebuild              пересчитать рейтинг из наблюдений
""")
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    parser.add_argument("--config", help="путь к config.json")
    parser.add_argument("--db", help="путь к базе (по умолчанию %s)" % DEFAULT_DB)

    sub = parser.add_subparsers(dest="cmd", metavar="КОМАНДА")

    p = sub.add_parser("run", help="источники + полный прогон (по умолчанию)")
    p.add_argument("--threads", type=int)
    p.add_argument("--trial", type=int, metavar="N", help="проверить N целей без применения к рейтингу")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("check", help="полный прогон по базе")
    p.add_argument("--threads", type=int)
    p.add_argument("--trial", type=int, metavar="N")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("update", help="только источники")
    p.set_defaults(func=cmd_update)

    p = sub.add_parser("probe", help="диагностика без влияния на рейтинг")
    p.add_argument("target", nargs="?", help="t.me-ссылка или host:port:secret")
    p.add_argument("--top", type=int)
    p.add_argument("--uniq-ip", action="store_true", dest="uniq_ip")
    p.set_defaults(func=cmd_probe, live=True, by="rating", min_eff=None)

    p = sub.add_parser("probe-dormant", help="обход кладбища")
    p.add_argument("--limit", type=int, default=50)
    p.set_defaults(func=cmd_probe_dormant)

    p = sub.add_parser("report", help="отчёт по базе")
    p.add_argument("--top", type=int)
    p.add_argument("--bottom", type=int)
    p.add_argument("--rating-min", type=float)
    p.add_argument("--rating-max", type=float)
    p.add_argument("--min-eff", type=float, dest="min_eff")
    p.add_argument("--live", action="store_true")
    p.add_argument("--uniq-ip", action="store_true", dest="uniq_ip",
                   help="по одной лучшей цели на каждый IP (из последнего прогона)")
    p.add_argument("--include-dormant", action="store_true")
    p.add_argument("--all", action="store_true")
    p.add_argument("--by", choices=["rating", "score"], default="rating")
    p.add_argument("--out", metavar="FILE.txt")
    p.add_argument("--limit", type=int, metavar="N", help="строк в консоли (по умолчанию 50, 0 — все)")
    p.add_argument("--mikrotik", action="store_true")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("diff", help="изменения между прогонами")
    p.add_argument("--since", type=int, metavar="RUN_ID")
    p.set_defaults(func=cmd_diff)

    p = sub.add_parser("history", help="история цели")
    p.add_argument("target")
    p.set_defaults(func=cmd_history)

    p = sub.add_parser("prune", help="архив и сжатие истории")
    p.add_argument("--archive", type=float, metavar="DAYS")
    p.add_argument("--compact", type=int, metavar="N")
    p.add_argument("--dry-run", action="store_true")
    p.set_defaults(func=cmd_prune)

    p = sub.add_parser("rebuild", help="пересчитать state из observations")
    p.set_defaults(func=cmd_rebuild)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        args.cmd = "run"
        args.func = cmd_run
        args.threads = None
        args.trial = 0
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\nпрервано")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
