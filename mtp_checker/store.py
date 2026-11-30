"""SQLite-хранилище целей, наблюдений, прогонов и кэша рейтинга.

Истина — таблица observations; state и целые счётчики — производные и всегда
пересобираются rebuild(). Частичные наблюдения (partial=1) пишутся для диагностики,
но не влияют ни на рейтинг, ни на счётчики.
"""

import json
import os
import sqlite3

from . import rating

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
  id          INTEGER PRIMARY KEY,
  started_at  REAL NOT NULL,
  finished_at REAL,
  status      TEXT NOT NULL,
  selection   TEXT,
  args_json   TEXT,
  sources_json TEXT,
  checked     INTEGER DEFAULT 0,
  ok_count    INTEGER DEFAULT 0,
  fail_count  INTEGER DEFAULT 0,
  skipped     INTEGER DEFAULT 0,
  excluded    INTEGER DEFAULT 0,
  control_failures INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS targets (
  id            INTEGER PRIMARY KEY,
  server        TEXT NOT NULL,
  port          INTEGER NOT NULL,
  secret        TEXT NOT NULL,
  identity      TEXT NOT NULL UNIQUE,
  state         TEXT NOT NULL DEFAULT 'active',
  absent_since  REAL,
  dormant_since REAL,
  dormant_reason TEXT,
  revived_at    REAL,
  episode       INTEGER NOT NULL DEFAULT 1,
  created_at    REAL NOT NULL,
  last_seen_in_sources REAL,
  try_total     INTEGER NOT NULL DEFAULT 0,
  ok_total      INTEGER NOT NULL DEFAULT 0,
  ep_try        INTEGER NOT NULL DEFAULT 0,
  ep_ok         INTEGER NOT NULL DEFAULT 0,
  streak_ok     INTEGER NOT NULL DEFAULT 0,
  streak_fail   INTEGER NOT NULL DEFAULT 0,
  checked_ip    TEXT,
  tags_json     TEXT
);
CREATE INDEX IF NOT EXISTS ix_targets_state ON targets(state);

CREATE TABLE IF NOT EXISTS observations (
  id        INTEGER PRIMARY KEY,
  run_id    INTEGER NOT NULL REFERENCES runs(id),
  target_id INTEGER NOT NULL REFERENCES targets(id),
  ts        REAL NOT NULL,
  episode   INTEGER NOT NULL,
  ok        INTEGER NOT NULL,
  tcp_ok    INTEGER,
  mode      TEXT,
  tcp_ms    INTEGER,
  error_kind TEXT,
  partial   INTEGER NOT NULL DEFAULT 0,
  reason    TEXT
);
CREATE INDEX IF NOT EXISTS ix_obs_target ON observations(target_id, ts);
CREATE INDEX IF NOT EXISTS ix_obs_run ON observations(run_id);

CREATE TABLE IF NOT EXISTS state (
  target_id INTEGER PRIMARY KEY REFERENCES targets(id),
  a         REAL NOT NULL DEFAULT 0,
  b         REAL NOT NULL DEFAULT 0,
  t_last    REAL,
  n_eff     REAL NOT NULL DEFAULT 0,
  rating    REAL NOT NULL DEFAULT 0.5,
  frozen_at REAL,
  last_check REAL,
  last_ok   REAL,
  last_fail REAL,
  lat_ewma  REAL,
  lat_n     INTEGER DEFAULT 0
);
"""

STATE_COLUMNS = ("a", "b", "t_last", "n_eff", "rating", "frozen_at",
                 "last_check", "last_ok", "last_fail", "lat_ewma", "lat_n")


def identity_for(server, port, secret):
    return "%s:%s:%s" % (str(server).strip().lower(), int(port), str(secret).strip().lower())


class Store:
    """Тонкая обёртка над SQLite. Модуль не ходит в сеть."""

    def __init__(self, path):
        self.path = path
        folder = os.path.dirname(os.path.abspath(path))
        if folder:
            os.makedirs(folder, exist_ok=True)
        self.conn = sqlite3.connect(path, timeout=30.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self):
        try:
            self.conn.close()
        except sqlite3.Error:
            pass

    # ---------------------------------------------------------------- targets
    def add_target(self, server, port, secret, now, tags=None, state="active"):
        """Добавляет цель, если такой identity ещё нет. Возвращает (id, created)."""
        ident = identity_for(server, port, secret)
        row = self.conn.execute("SELECT id FROM targets WHERE identity = ?", (ident,)).fetchone()
        if row is not None:
            return int(row["id"]), False
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO targets (server, port, secret, identity, state, created_at,"
                " last_seen_in_sources, tags_json) VALUES (?,?,?,?,?,?,?,?)",
                (str(server).lower(), int(port), str(secret).lower(), ident, state, now, now,
                 json.dumps(tags or [], ensure_ascii=False)),
            )
            target_id = int(cur.lastrowid)
        return target_id, True

    def get_target(self, target_id):
        return self.conn.execute("SELECT * FROM targets WHERE id = ?", (int(target_id),)).fetchone()

    def find_target(self, server, port, secret):
        ident = identity_for(server, port, secret)
        return self.conn.execute("SELECT * FROM targets WHERE identity = ?", (ident,)).fetchone()

    def list_targets(self, state=None):
        if state:
            if isinstance(state, str):
                state = [state]
            marks = ",".join("?" for _ in state)
            return self.conn.execute(
                "SELECT * FROM targets WHERE state IN (%s) ORDER BY id" % marks, tuple(state)
            ).fetchall()
        return self.conn.execute("SELECT * FROM targets ORDER BY id").fetchall()

    def set_state(self, target_id, state, reason=None, when=None, revived=False):
        with self.conn:
            self.conn.execute(
                "UPDATE targets SET state = ?, dormant_reason = ?, dormant_since = ?, revived_at = ?"
                " WHERE id = ?",
                (state, reason,
                 when if state == "dormant" else None,
                 when if revived else self.get_target(target_id)["revived_at"],
                 int(target_id)),
            )
            if revived:
                self.conn.execute(
                    "UPDATE targets SET episode = episode + 1, ep_try = 0, ep_ok = 0,"
                    " streak_ok = 0, streak_fail = 0 WHERE id = ?", (int(target_id),)
                )
                self.conn.execute("DELETE FROM state WHERE target_id = ?", (int(target_id),))

    # ------------------------------------------------------------------- runs
    def create_run(self, now, selection="full", args=None, sources=None):
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO runs (started_at, status, selection, args_json, sources_json)"
                " VALUES (?, 'running', ?, ?, ?)",
                (now, selection, json.dumps(args or {}, ensure_ascii=False),
                 json.dumps(sources or [], ensure_ascii=False)),
            )
        return int(cur.lastrowid)

    def finish_run(self, run_id, status, checked=0, ok_count=0, fail_count=0,
                   skipped=0, excluded=0, control_failures=0, now=None):
        with self.conn:
            self.conn.execute(
                "UPDATE runs SET finished_at = ?, status = ?, checked = ?, ok_count = ?, fail_count = ?,"
                " skipped = ?, excluded = ?, control_failures = ? WHERE id = ?",
                (now, status, checked, ok_count, fail_count, skipped, excluded, control_failures, int(run_id)),
            )

    def last_run(self, status=None):
        query = "SELECT * FROM runs WHERE finished_at IS NOT NULL"
        args = []
        if status:
            query += " AND status = ?"
            args.append(status)
        query += " ORDER BY finished_at DESC, id DESC LIMIT 1"
        return self.conn.execute(query, tuple(args)).fetchone()

    # ----------------------------------------------------------- observations
    def record(self, run_id, target_id, ts, ok, half_life, partial=0, reason=None,
               tcp_ok=None, mode=None, tcp_ms=None, error_kind=None, weight=1.0):
        """Пишет наблюдение и (если не partial) обновляет state и счётчики."""
        target = self.get_target(target_id)
        if target is None:
            raise KeyError("нет цели id=%s" % target_id)
        episode = int(target["episode"])

        with self.conn:
            self.conn.execute(
                "INSERT INTO observations (run_id, target_id, ts, episode, ok, tcp_ok, mode,"
                " tcp_ms, error_kind, partial, reason) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (int(run_id), int(target_id), ts, episode, 1 if ok else 0,
                 None if tcp_ok is None else (1 if tcp_ok else 0),
                 mode, tcp_ms, error_kind, int(partial), reason),
            )
            if partial:
                return

            row = self.conn.execute("SELECT * FROM state WHERE target_id = ?", (int(target_id),)).fetchone()
            state = rating.RatingState(
                a=float(row["a"]) if row else 0.0,
                b=float(row["b"]) if row else 0.0,
                t_last=float(row["t_last"]) if row and row["t_last"] is not None else 0.0,
            )
            new = rating.update(state, bool(ok), ts, half_life, weight)
            n_eff = new.a + new.b
            value = rating.compute_rating(new.a, new.b)

            last_ok = row["last_ok"] if row else None
            last_fail = row["last_fail"] if row else None
            if ok:
                last_ok = ts
            else:
                last_fail = ts

            lat_ewma = row["lat_ewma"] if row else None
            lat_n = int(row["lat_n"] or 0) if row else 0
            if ok and tcp_ms is not None:
                lat_ewma = tcp_ms if lat_ewma is None else (0.7 * lat_ewma + 0.3 * tcp_ms)
                lat_n += 1

            if row is None:
                self.conn.execute(
                    "INSERT INTO state (target_id, a, b, t_last, n_eff, rating, last_check,"
                    " last_ok, last_fail, lat_ewma, lat_n) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (int(target_id), new.a, new.b, new.t_last, n_eff, value, ts,
                     last_ok, last_fail, lat_ewma, lat_n),
                )
            else:
                self.conn.execute(
                    "UPDATE state SET a=?, b=?, t_last=?, n_eff=?, rating=?, last_check=?,"
                    " last_ok=?, last_fail=?, lat_ewma=?, lat_n=? WHERE target_id=?",
                    (new.a, new.b, new.t_last, n_eff, value, ts, last_ok, last_fail,
                     lat_ewma, lat_n, int(target_id)),
                )

            self.conn.execute(
                "UPDATE targets SET try_total = try_total + 1, ok_total = ok_total + ?,"
                " ep_try = ep_try + 1, ep_ok = ep_ok + ?,"
                " streak_ok = CASE WHEN ? THEN streak_ok + 1 ELSE 0 END,"
                " streak_fail = CASE WHEN ? THEN 0 ELSE streak_fail + 1 END WHERE id = ?",
                (1 if ok else 0, 1 if ok else 0, 1 if ok else 0, 1 if ok else 0, int(target_id)),
            )

    def get_state(self, target_id):
        return self.conn.execute("SELECT * FROM state WHERE target_id = ?", (int(target_id),)).fetchone()

    # -------------------------------------------------------------- rebuild
    def rebuild(self, half_life):
        """Полный пересчёт state и целых счётчиков из observations (partial=0)."""
        obs = self.conn.execute(
            "SELECT target_id, ts, ok, episode FROM observations"
            " WHERE partial = 0 ORDER BY ts, id"
        ).fetchall()

        with self.conn:
            self.conn.execute("DELETE FROM state")
            self.conn.execute(
                "UPDATE targets SET try_total=0, ok_total=0, ep_try=0, ep_ok=0,"
                " streak_ok=0, streak_fail=0"
            )
            # last_ok/last_fail восстанавливаем отдельно (state пересобирается целиком)
            self.conn.execute("UPDATE targets SET checked_ip = checked_ip")

        counters = {}
        states = {}
        current_episode = {}

        for row in obs:
            target_id = int(row["target_id"])
            ts = float(row["ts"])
            ok = bool(row["ok"])
            episode = int(row["episode"])

            if target_id not in current_episode or current_episode[target_id] != episode:
                current_episode[target_id] = episode
                states[target_id] = rating.RatingState()

            st = states[target_id]
            st = rating.update(st, ok, ts, half_life)
            states[target_id] = st

            cnt = counters.setdefault(target_id, {
                "try_total": 0, "ok_total": 0, "ep_try": 0, "ep_ok": 0,
                "streak_ok": 0, "streak_fail": 0, "last_ok": None, "last_fail": None,
            })
            cnt["try_total"] += 1
            cnt["ok_total"] += 1 if ok else 0
            cnt["ep_try"] += 1
            cnt["ep_ok"] += 1 if ok else 0
            if ok:
                cnt["streak_ok"] += 1
                cnt["streak_fail"] = 0
                cnt["last_ok"] = ts
            else:
                cnt["streak_fail"] += 1
                cnt["streak_ok"] = 0
                cnt["last_fail"] = ts

        with self.conn:
            for target_id, st in states.items():
                cnt = counters[target_id]
                n_eff = st.a + st.b
                value = rating.compute_rating(st.a, st.b)
                self.conn.execute(
                    "INSERT INTO state (target_id, a, b, t_last, n_eff, rating, last_check,"
                    " last_ok, last_fail) VALUES (?,?,?,?,?,?,?,?,?)",
                    (target_id, st.a, st.b, st.t_last, n_eff, value, st.t_last,
                     cnt["last_ok"], cnt["last_fail"]),
                )
                self.conn.execute(
                    "UPDATE targets SET try_total=?, ok_total=?, ep_try=?, ep_ok=?,"
                    " streak_ok=?, streak_fail=? WHERE id=?",
                    (cnt["try_total"], cnt["ok_total"], cnt["ep_try"], cnt["ep_ok"],
                     cnt["streak_ok"], cnt["streak_fail"], target_id),
                )

        return len(obs)

    # ------------------------------------------------------------- helpers
    def touch_seen(self, target_id, now):
        with self.conn:
            self.conn.execute(
                "UPDATE targets SET last_seen_in_sources = ?, absent_since = NULL WHERE id = ?",
                (now, int(target_id)),
            )

    def mark_absent(self, target_id, now):
        with self.conn:
            self.conn.execute(
                "UPDATE targets SET absent_since = COALESCE(absent_since, ?) WHERE id = ?",
                (now, int(target_id)),
            )

    def set_checked_ip(self, target_id, ip):
        if not ip:
            return
        with self.conn:
            self.conn.execute(
                "UPDATE targets SET checked_ip = ? WHERE id = ?", (str(ip), int(target_id))
            )

    def count_observations(self, partial=None):
        sql = "SELECT COUNT(*) AS n FROM observations"
        args = ()
        if partial is not None:
            sql += " WHERE partial = ?"
            args = (int(partial),)
        return int(self.conn.execute(sql, args).fetchone()["n"])

    def dormant_candidates(self, limit):
        return self.conn.execute(
            "SELECT t.* FROM targets t LEFT JOIN state s ON s.target_id = t.id"
            " WHERE t.state = 'dormant' ORDER BY COALESCE(s.last_check, 0) ASC LIMIT ?",
            (int(limit),),
        ).fetchall()
