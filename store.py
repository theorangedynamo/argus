"""Long-term Skynet event store (SQLite, WAL).

Mirrors the router's history.db 1:1:
  events          - every column of Skynet's events table (all kinds 1-5, mac BLOB,
                    flags, icmp_*, inif/outif, len, nullable sport), keyed by
                    (generation, router_id) so a recreated router DB never collides.
  hours           - Skynet's hourly rollup, all kinds (hour, kind, hits, bytes).
  days / days_country / days_src / days_port - our own rollups for long ranges.
  settings_history- sha + raw Skynet settings.js each time it changes.
  meta            - sync state, retention, last prune.

Retention: everything older than RETENTION_DAYS (default 182 = 6 months) is pruned daily.
"""
import hashlib
import json
import os
import re
import sqlite3
import time

# Skynet's per-run summary line. Skynet v9 writes it to router syslog (and to
# the older events.log in v8); ARGUS turns every match into a ban-set snapshot:
#   Skynet: [#] 50455 IPs (+0) -- 59937 Ranges Banned (+0) || 56058 Inbound -- ...
BAN_COUNTER_RE = re.compile(
    r"Skynet:\s*\[#\]\s*(\d+)\s*IPs.*?(\d+)\s*Ranges Banned.*?(\d+)\s*Inbound.*?(\d+)\s*Outbound")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  router_id INTEGER NOT NULL,
  generation INTEGER NOT NULL,
  ts INTEGER NOT NULL,
  kind INTEGER NOT NULL,
  src INTEGER NOT NULL,
  dst INTEGER NOT NULL,
  proto INTEGER NOT NULL,
  sport INTEGER,
  dport INTEGER,
  len INTEGER NOT NULL,
  inif TEXT,
  outif TEXT,
  mac BLOB,
  flags INTEGER NOT NULL,
  icmp_type INTEGER,
  icmp_code INTEGER,
  captured_at INTEGER NOT NULL,
  UNIQUE (generation, router_id)
);
CREATE INDEX IF NOT EXISTS ev_ts ON events (ts);
CREATE INDEX IF NOT EXISTS ev_kind_ts ON events (kind, ts);
CREATE INDEX IF NOT EXISTS ev_kind_src_ts ON events (kind, src, ts);
CREATE TABLE IF NOT EXISTS hours (
  hour INTEGER NOT NULL, kind INTEGER NOT NULL, hits INTEGER NOT NULL, bytes INTEGER NOT NULL,
  PRIMARY KEY (hour, kind)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS days (
  day INTEGER NOT NULL, kind INTEGER NOT NULL, hits INTEGER NOT NULL, bytes INTEGER NOT NULL,
  PRIMARY KEY (day, kind)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS days_country (
  day INTEGER NOT NULL, kind INTEGER NOT NULL, cc TEXT NOT NULL,
  hits INTEGER NOT NULL, ips INTEGER NOT NULL,
  PRIMARY KEY (day, kind, cc)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS days_src (
  day INTEGER NOT NULL, kind INTEGER NOT NULL, src INTEGER NOT NULL, hits INTEGER NOT NULL,
  PRIMARY KEY (day, kind, src)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS days_port (
  day INTEGER NOT NULL, kind INTEGER NOT NULL, dport INTEGER NOT NULL, hits INTEGER NOT NULL,
  PRIMARY KEY (day, kind, dport)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS settings_history (
  at INTEGER PRIMARY KEY, sha TEXT NOT NULL, json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS skynet_feeds (
  name TEXT PRIMARY KEY, url TEXT, enabled INTEGER, state TEXT, entries INTEGER,
  checked INTEGER, success INTEGER, changed INTEGER, captured_at INTEGER
);
CREATE TABLE IF NOT EXISTS skynet_countries (
  code TEXT PRIMARY KEY, url TEXT, state TEXT, entries INTEGER,
  checked INTEGER, success INTEGER, changed INTEGER, captured_at INTEGER
);
CREATE TABLE IF NOT EXISTS skynet_rules (
  id TEXT PRIMARY KEY, kind TEXT, action TEXT, type TEXT, target TEXT, entry TEXT, comment TEXT,
  display TEXT, count INTEGER, state TEXT, checked INTEGER, success INTEGER, created INTEGER,
  expires INTEGER, resolved TEXT, captured_at INTEGER
);
CREATE TABLE IF NOT EXISTS skynet_iot (
  ip TEXT PRIMARY KEY, mac TEXT, name TEXT, state TEXT, blocked INTEGER, captured_at INTEGER
);
CREATE TABLE IF NOT EXISTS skynet_actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, fingerprint TEXT UNIQUE, epoch INTEGER, time TEXT,
  origin TEXT, result TEXT, area TEXT, operation TEXT, target TEXT, entries TEXT, detail TEXT,
  txn TEXT, first_seen INTEGER
);
CREATE TABLE IF NOT EXISTS ban_counters (
  id INTEGER PRIMARY KEY AUTOINCREMENT, fingerprint TEXT UNIQUE, epoch INTEGER, time TEXT,
  ips INTEGER, ranges INTEGER, inbound INTEGER, outbound INTEGER, text TEXT
);
CREATE TABLE IF NOT EXISTS aiprotect (
  domain TEXT PRIMARY KEY, first_seen INTEGER, last_seen INTEGER, verdict TEXT, ips TEXT,
  meta TEXT, captured_at INTEGER
);
CREATE TABLE IF NOT EXISTS aiprot_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, fp TEXT UNIQUE, ts INTEGER NOT NULL, type INTEGER NOT NULL,
  mac TEXT, src TEXT, dst TEXT, cat_id TEXT, severity TEXT, dir TEXT, eid TEXT, captured_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS aip_ts ON aiprot_events (ts);
CREATE INDEX IF NOT EXISTS aip_type_ts ON aiprot_events (type, ts);
CREATE TABLE IF NOT EXISTS app_traffic (
  mac TEXT NOT NULL, app TEXT NOT NULL, cat TEXT NOT NULL, hour INTEGER NOT NULL,
  tx INTEGER NOT NULL, rx INTEGER NOT NULL, PRIMARY KEY (mac, app, cat, hour)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS appt_hour ON app_traffic (hour);
CREATE TABLE IF NOT EXISTS router_clients (
  mac TEXT PRIMARY KEY, name TEXT, ip TEXT, hostname TEXT, conn TEXT, ifname TEXT, ap TEXT,
  rssi INTEGER, auth TEXT, online INTEGER DEFAULT 0, first_seen INTEGER, last_seen INTEGER, seed INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS router_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, fp TEXT UNIQUE, ts INTEGER NOT NULL, category TEXT, severity TEXT,
  message TEXT, captured_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS revent_ts ON router_events (ts);
CREATE INDEX IF NOT EXISTS revent_cat_ts ON router_events (category, ts);
CREATE TABLE IF NOT EXISTS tailnet_traffic (
  ts INTEGER NOT NULL, key TEXT NOT NULL, hostname TEXT,
  rx_delta INTEGER NOT NULL, tx_delta INTEGER NOT NULL, online INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (ts, key)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS tnt_ts ON tailnet_traffic (ts);
CREATE TABLE IF NOT EXISTS tailnet_hours (
  hour INTEGER NOT NULL, key TEXT NOT NULL, hostname TEXT,
  rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (hour, key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS alert_state (
  key TEXT PRIMARY KEY,
  last_sent INTEGER NOT NULL DEFAULT 0,
  last_value TEXT,
  count INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS alert_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  event TEXT NOT NULL,
  severity TEXT,
  title TEXT,
  message TEXT,
  channel TEXT,
  status TEXT,
  error TEXT
);
CREATE INDEX IF NOT EXISTS alert_log_ts ON alert_log(ts);
"""

DAY = 86400


def day_floor(ts):
    return (int(ts) // DAY) * DAY


class Store:
    def __init__(self, path, retention_days=365):
        self.path = path
        self.retention_days = int(retention_days)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fresh = not os.path.exists(path)
        self.con = sqlite3.connect(path, timeout=60)
        self.con.execute("PRAGMA journal_mode=WAL")
        self.con.execute("PRAGMA synchronous=NORMAL")
        if fresh:
            self.con.execute("PRAGMA auto_vacuum=INCREMENTAL")
        self.con.executescript(SCHEMA)
        if fresh:
            self.con.execute("VACUUM")
        self.con.commit()

    # --- meta helpers ---
    def get_meta(self, key, default=None):
        r = self.con.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return r[0] if r else default

    def set_meta(self, key, value):
        self.con.execute(
            "INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )

    # --- sync ---
    def sync(self, snap_con, settings_text=None, now=None):
        """Copy new router rows into the store. snap_con is the /data/history.db snapshot."""
        now = int(now or time.time())
        gen = int(self.get_meta("generation", 1))
        last = int(self.get_meta("last_router_id", 0))

        row = snap_con.execute("SELECT max(id), min(id), count(*) FROM events").fetchone()
        max_id, min_id, _ = row
        if max_id is not None:
            if max_id < last:  # router DB was recreated: ids restarted
                gen += 1
                last = 0
                self.set_meta("generation", gen)
                self.set_meta("last_router_id", 0)
            # Pull the new router rows in bounded batches instead of one 500k
            # fetchall + second full list; this keeps memory flat on first sync.
            cur = snap_con.execute(
                "SELECT id, ts, kind, src, dst, proto, sport, dport, len, inif, outif, mac, flags, "
                "icmp_type, icmp_code FROM events WHERE id > ? ORDER BY id",
                (last,),
            )
            last_id = last
            insert_sql = (
                "INSERT OR IGNORE INTO events(router_id, generation, ts, kind, src, dst, proto, sport, "
                "dport, len, inif, outif, mac, flags, icmp_type, icmp_code, captured_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
            )
            while True:
                rows = cur.fetchmany(5000)
                if not rows:
                    break
                self.con.executemany(insert_sql, [
                    (r[0], gen, r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], r[10], r[11],
                     r[12], r[13], r[14], now) for r in rows
                ])
                last_id = rows[-1][0]
            if last_id != last:
                self.set_meta("last_router_id", last_id)

        # hours rollup: first run copies all of Skynet's history; after that resync the last
        # couple of hours (they keep incrementing) plus everything newer
        hmax = snap_con.execute("SELECT max(hour) FROM hours").fetchone()[0]
        if hmax is not None:
            last_h = int(self.get_meta("last_hours_hour", 0))
            since = 0 if last_h == 0 else max(0, min(last_h, hmax) - 2 * 3600)
            hrows = snap_con.execute(
                "SELECT hour, kind, hits, bytes FROM hours WHERE hour >= ? ORDER BY hour", (since,)
            ).fetchall()
            if hrows:
                self.con.executemany(
                    "INSERT INTO hours(hour, kind, hits, bytes) VALUES(?,?,?,?) "
                    "ON CONFLICT(hour, kind) DO UPDATE SET hits=excluded.hits, bytes=excluded.bytes",
                    hrows,
                )
                new_last = max(last_h, hmax)
                self.set_meta("last_hours_hour", new_last)
        # router meta snapshot (for reference)
        for k, v in snap_con.execute("SELECT key, value FROM meta").fetchall():
            self.set_meta("skynet:" + k, v)

        if settings_text:
            sha = hashlib.sha256(settings_text.encode("utf-8", "replace")).hexdigest()
            prev = self.con.execute("SELECT sha FROM settings_history ORDER BY at DESC LIMIT 1").fetchone()
            if not prev or prev[0] != sha:
                self.con.execute(
                    "INSERT OR REPLACE INTO settings_history(at, sha, json) VALUES(?,?,?)",
                    (now, sha, settings_text),
                )
        self.con.commit()


    # --- push-mode ingest (rows sent by the router-side ARGUS push agent) ---
    def ingest(self, events, hours, settings_text=None, router_max_id=None, now=None):
        """Insert rows pushed by the router: events [(router_id,ts,kind,src,dst,proto,sport,dport,len,
        inif,outif,mac,flags,icmp_type,icmp_code)...] and hours [(hour,kind,hits,bytes)...]."""
        now = int(now or time.time())
        gen = int(self.get_meta("generation", 1))
        last = int(self.get_meta("last_router_id", 0))
        if router_max_id is not None and int(router_max_id) < last:
            # router history.db was recreated: ids restarted from 1 -> new generation
            gen += 1
            self.set_meta("generation", gen)
            self.set_meta("last_router_id", 0)
        n = 0
        if events:
            self.con.executemany(
                "INSERT OR IGNORE INTO events(router_id, generation, ts, kind, src, dst, proto, sport, "
                "dport, len, inif, outif, mac, flags, icmp_type, icmp_code, captured_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(e[0], gen, e[1], e[2], e[3], e[4], e[5], e[6], e[7], e[8], e[9], e[10], e[11],
                  e[12], e[13], e[14], now) for e in events],
            )
            n = len(events)
            mx = max(int(e[0]) for e in events)
            if mx > last:
                self.set_meta("last_router_id", mx)
        if hours:
            self.con.executemany(
                "INSERT INTO hours(hour, kind, hits, bytes) VALUES(?,?,?,?) "
                "ON CONFLICT(hour, kind) DO UPDATE SET hits=excluded.hits, bytes=excluded.bytes",
                [(int(h[0]), int(h[1]), int(h[2]), int(h[3])) for h in hours],
            )
            hm = max(int(h[0]) for h in hours)
            lh = int(self.get_meta("last_hours_hour", 0))
            if hm > lh:
                self.set_meta("last_hours_hour", hm)
        if settings_text:
            sha = hashlib.sha256(settings_text.encode("utf-8", "replace")).hexdigest()
            prev = self.con.execute("SELECT sha FROM settings_history ORDER BY at DESC LIMIT 1").fetchone()
            if not prev or prev[0] != sha:
                self.con.execute(
                    "INSERT OR REPLACE INTO settings_history(at, sha, json) VALUES(?,?,?)",
                    (now, sha, settings_text),
                )
        self.con.commit()
        return n

    # --- rollups ---
    def rebuild_days(self, upto_ts):
        """Recompute days + event-derived rollups for the current day and any missing days."""
        today = day_floor(upto_ts)
        # --- days (from hours) ---
        last = int(self.get_meta("days_hours_day", 0))
        hmin = self.con.execute("SELECT min(hour) FROM hours").fetchone()[0]
        if hmin is not None:
            hmin_day = day_floor(hmin)
            covered_from = int(self.get_meta("days_hours_from", 0))
            if covered_from == 0 or hmin_day < covered_from:
                start = hmin_day          # hours backfill reached further back: rebuild from there
                self.set_meta("days_hours_from", hmin_day)
            else:
                start = max(hmin_day, last if last else hmin_day)
            if start > today:
                start = today
            self.con.execute("DELETE FROM days WHERE day >= ? AND day <= ?", (start, today))
            self.con.execute(
                "INSERT INTO days(day, kind, hits, bytes) "
                "SELECT (hour/86400)*86400 AS d, kind, sum(hits), sum(bytes) FROM hours "
                "WHERE hour >= ? AND hour < ? GROUP BY d, kind",
                (start, today + DAY),
            )
            self.set_meta("days_hours_day", today + DAY)

        # --- event-derived rollups (country / src / port) ---
        emin = self.con.execute("SELECT min(ts) FROM events").fetchone()[0]
        if emin is None:
            self.con.commit()
            return
        emin_day = day_floor(emin)
        covered_from = int(self.get_meta("days_events_from", 0))
        last_e = int(self.get_meta("days_events_day", 0))
        if covered_from == 0 or emin_day < covered_from:
            # new (older) events appeared: sweep again from the new earliest day
            covered_from = emin_day
            self.set_meta("days_events_from", covered_from)
            last_e = emin_day
        start_e = last_e if last_e else emin_day
        if start_e > today:
            start_e = today
        # today is always rebuilt; missing older days catch up 30 per cycle
        end_e = min(today, start_e + 29 * DAY)
        for d in range(start_e, end_e + DAY, DAY):
            self.con.execute("DELETE FROM days_country WHERE day=?", (d,))
            self.con.execute("DELETE FROM days_src WHERE day=?", (d,))
            self.con.execute("DELETE FROM days_port WHERE day=?", (d,))
            by_country = {}
            for kind, src_int, hits in self.con.execute(
                "SELECT kind, src, count(*) FROM events WHERE ts >= ? AND ts < ? GROUP BY kind, src",
                (d, d + DAY),
            ).fetchall():
                self.con.execute(
                    "INSERT INTO days_src(day, kind, src, hits) VALUES(?,?,?,?)", (d, kind, src_int, hits)
                )
                cc = (self.country_hook(src_int) if self.country_hook else "") or "??"
                rec = by_country.setdefault((kind, cc), [0, 0])
                rec[0] += hits
                rec[1] += 1
            self.con.executemany(
                "INSERT INTO days_country(day, kind, cc, hits, ips) VALUES(?,?,?,?,?)",
                [(d, kind, cc, v[0], v[1]) for (kind, cc), v in by_country.items()],
            )
            self.con.executemany(
                "INSERT INTO days_port(day, kind, dport, hits) VALUES(?,?,?,?)",
                [(d, kind, dport, hits) for kind, dport, hits in self.con.execute(
                    "SELECT kind, coalesce(dport, -1), count(*) FROM events WHERE ts >= ? AND ts < ? "
                    "GROUP BY kind, coalesce(dport, -1)",
                    (d, d + DAY),
                )],
            )
        self.set_meta("days_events_day", (end_e + DAY) if end_e < today else today + DAY)
        self.con.commit()

    def sync_settings_tables(self, v, now):
        """Refresh the snapshot tables (feeds/countries/rules/IoT) and merge audit actions."""
        import hashlib as _h
        for t in ("skynet_feeds", "skynet_countries", "skynet_rules", "skynet_iot"):
            self.con.execute(f"DELETE FROM {t}")
        for f in v.get("SkynetFeeds") or []:
            if not isinstance(f, dict):
                continue
            self.con.execute(
                "INSERT OR REPLACE INTO skynet_feeds(name,url,enabled,state,entries,checked,success,changed,captured_at) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (f.get("name"), f.get("url"), int(bool(f.get("enabled"))), f.get("state"),
                 f.get("entries"), f.get("checked"), f.get("success"), f.get("changed"), now),
            )
        for c in v.get("SkynetCountries") or []:
            if not isinstance(c, dict):
                continue
            self.con.execute(
                "INSERT OR REPLACE INTO skynet_countries(code,url,state,entries,checked,success,changed,captured_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (c.get("code"), c.get("url"), c.get("state"), c.get("entries"),
                 c.get("checked"), c.get("success"), c.get("changed"), now),
            )
        for r in v.get("SkynetRules") or []:
            if not isinstance(r, dict):
                continue
            self.con.execute(
                "INSERT OR REPLACE INTO skynet_rules(id,kind,action,type,target,entry,comment,display,count,state,"
                "checked,success,created,expires,resolved,captured_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (r.get("id"), r.get("kind"), r.get("action"), r.get("type"), r.get("target"), r.get("entry"),
                 r.get("comment"), r.get("display"), r.get("count"), r.get("state"), r.get("checked"),
                 r.get("success"), r.get("created"), r.get("expires"), r.get("resolved"), now),
            )
        for d in v.get("SkynetIOTDevices") or []:
            if not isinstance(d, dict):
                continue
            self.con.execute(
                "INSERT OR REPLACE INTO skynet_iot(ip,mac,name,state,blocked,captured_at) VALUES(?,?,?,?,?,?)",
                (d.get("ip"), d.get("mac"), d.get("name"), d.get("state"), int(bool(d.get("blocked"))), now),
            )
        # v8 audit rows sometimes carried the summary line; parse those too
        # (v9 moved the summary to syslog, handled by ingest_router_events).
        for a in v.get("SkynetActions") or []:
            if not isinstance(a, dict):
                continue
            key = "|".join(str(a.get(k) or "") for k in ("epoch", "time", "origin", "result", "area", "operation",
                                                         "target", "entries", "detail", "transaction"))
            fp = _h.sha1(key.encode("utf-8", "replace")).hexdigest()
            self.con.execute(
                "INSERT OR IGNORE INTO skynet_actions(fingerprint,epoch,time,origin,result,area,operation,target,"
                "entries,detail,txn,first_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (fp, int(a.get("epoch") or 0), a.get("time"), a.get("origin"), a.get("result"), a.get("area"),
                 a.get("operation"), a.get("target"), a.get("entries"), a.get("detail"), a.get("transaction"), now),
            )
            m = BAN_COUNTER_RE.search(str(a.get("entries") or ""))
            if m:
                self.con.execute(
                    "INSERT OR IGNORE INTO ban_counters(fingerprint,epoch,time,ips,ranges,inbound,outbound,text) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    (fp, int(a.get("epoch") or 0), a.get("time"), int(m.group(1)), int(m.group(2)),
                     int(m.group(3)), int(m.group(4)), a.get("entries")[:300]),
                )
        self.con.commit()

    def replace_aiprotect(self, rows, now):
        self.con.execute("DELETE FROM aiprotect")
        self.con.executemany(
            "INSERT OR REPLACE INTO aiprotect(domain,first_seen,last_seen,verdict,ips,meta,captured_at) "
            "VALUES(?,?,?,?,?,?,?)", rows)
        self.con.commit()

    country_hook = None  # set by app: int(ip) -> 'CC' or ''

    def upsert_aiprot_events(self, rows, now):
        n = 0
        for ts, typ, mac, src, dst, cat_id, severity, direc, eid in rows:
            fp = hashlib.sha1(("|".join(str(x or "") for x in (ts, typ, mac, src, dst, eid, direc, cat_id, severity))).encode()).hexdigest()
            cur = self.con.execute(
                "INSERT OR IGNORE INTO aiprot_events(fp,ts,type,mac,src,dst,cat_id,severity,dir,eid,captured_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (fp, int(ts), int(typ), mac, src, dst, cat_id, severity, direc, eid, int(now)))
            n += cur.rowcount or 0
        self.con.commit()
        return n

    def upsert_app_traffic(self, rows):
        self.con.executemany(
            "INSERT OR REPLACE INTO app_traffic(mac,app,cat,hour,tx,rx) VALUES(?,?,?,?,?,?)", rows)
        self.con.commit()

    def update_router_clients(self, clients, now, seed=False):
        now = int(now)
        known = {r[0] for r in self.con.execute("SELECT mac FROM router_clients")}
        self.con.execute("UPDATE router_clients SET online=0")
        new = []
        for c in clients:
            mac = str(c.get("mac") or "").upper()
            if not mac:
                continue
            is_new = mac not in known
            first = now if is_new else None
            self.con.execute(
                "INSERT INTO router_clients(mac,name,ip,hostname,conn,ifname,ap,rssi,auth,online,first_seen,last_seen,seed) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(mac) DO UPDATE SET name=excluded.name, ip=excluded.ip, "
                "hostname=excluded.hostname, conn=excluded.conn, ifname=excluded.ifname, ap=excluded.ap, rssi=excluded.rssi, "
                "auth=excluded.auth, online=excluded.online, last_seen=excluded.last_seen",
                (mac, c.get("name"), c.get("ip"), c.get("hostname"), c.get("conn"), c.get("ifname"), c.get("ap"),
                 c.get("rssi"), c.get("auth"), int(c.get("online") or 0),
                 first if is_new else now, now, 1 if (seed and is_new) else 0))
            if is_new and not seed:
                new.append(mac)
            if is_new:
                known.add(mac)
        self.con.commit()
        return new

    def _insert_ban_counter(self, epoch, time_text, match, text, fp):
        """Store one ban-set snapshot parsed from a Skynet summary line.

        Returns True when a new row was written; the fingerprint makes repeats
        (the same syslog line re-read from a rotated log) a no-op.
        """
        cur = self.con.execute(
            "INSERT OR IGNORE INTO ban_counters(fingerprint,epoch,time,ips,ranges,inbound,outbound,text) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (fp, int(epoch), time_text, int(match.group(1)), int(match.group(2)),
             int(match.group(3)), int(match.group(4)), text[:300]),
        )
        return bool(cur.rowcount)

    def ingest_router_events(self, rows, now):
        """Store router syslog rows; Skynet summary lines also feed ban_counters.

        Skynet v9 reports its IPs/Ranges/Inbound/Outbound counters in syslog only
        (the audit log stopped carrying them), so this is the live source for the
        Activity tab's Banned Set Growth chart.
        """
        n = 0
        counters = 0
        for ts, cat, sev, msg in rows:
            fp = hashlib.sha1(("%s|%s" % (ts, msg)).encode("utf-8", "replace")).hexdigest()
            cur = self.con.execute(
                "INSERT OR IGNORE INTO router_events(fp,ts,category,severity,message,captured_at) VALUES(?,?,?,?,?,?)",
                (fp, int(ts), cat, sev, msg, int(now)))
            n += cur.rowcount or 0
            if "Ranges Banned" in msg:
                counters += self._record_syslog_ban_counter(ts, msg)
        self.con.commit()
        if counters:
            self.set_meta("ban_counters_source", "syslog")
        return n

    def _record_syslog_ban_counter(self, ts, msg):
        """Parse one syslog line into ban_counters; later duplicates of the same
        timestamp+message are ignored by fingerprint."""
        m = BAN_COUNTER_RE.search(msg or "")
        if not m:
            return 0
        try:
            time_text = time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime(int(ts)))
        except Exception:
            time_text = str(ts)
        fp = hashlib.sha1(("rc|%s|%s" % (int(ts), msg)).encode("utf-8", "replace")).hexdigest()
        return 1 if self._insert_ban_counter(ts, time_text, m, msg, fp) else 0

    def backfill_ban_counters(self):
        """One-time idempotent fill of ban_counters from router_events.

        router_events already holds Skynet summary lines from before this parser
        existed; re-reading them gives the chart its recent history right away.
        Run once at collector startup; fingerprints prevent duplicate rows.
        """
        n = 0
        for ts, msg in self.con.execute(
                "SELECT ts, message FROM router_events WHERE message LIKE '%Ranges Banned%' ORDER BY ts"):
            n += self._record_syslog_ban_counter(ts, msg)
        if n:
            self.con.commit()
        return n

    # --- retention ---
    def prune(self, now=None, force=False):
        now = int(now or time.time())
        last = int(self.get_meta("last_prune_at", 0))
        if not force and now - last < DAY:
            return 0
        cutoff = now - self.retention_days * DAY
        cutoff_day = day_floor(cutoff)
        cur = self.con.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
        n = cur.rowcount or 0
        self.con.execute("DELETE FROM hours WHERE hour < ?", (cutoff,))
        for t in ("days", "days_country", "days_src", "days_port"):
            self.con.execute(f"DELETE FROM {t} WHERE day < ?", (cutoff_day,))
        self.con.execute("DELETE FROM settings_history WHERE at < ?", (cutoff,))
        self.con.execute("DELETE FROM aiprot_events WHERE ts < ?", (cutoff,))
        self.con.execute("DELETE FROM router_events WHERE ts < ?", (cutoff,))
        self.con.execute("DELETE FROM app_traffic WHERE hour < ?", (cutoff,))
        self.con.execute("DELETE FROM skynet_actions WHERE epoch < ?", (cutoff,))
        self.con.execute("DELETE FROM ban_counters WHERE epoch < ?", (cutoff,))
        self.con.execute("DELETE FROM alert_log WHERE ts < ?", (cutoff,))
        raw_cut = max(cutoff, now - 30 * DAY)
        self.con.execute("DELETE FROM tailnet_traffic WHERE ts < ?", (raw_cut,))
        self.con.execute("DELETE FROM tailnet_hours WHERE hour < ?", (cutoff,))
        self.set_meta("last_prune_at", now)
        self.con.commit()
        try:
            self.con.execute("PRAGMA incremental_vacuum(4000)")
            self.con.commit()
        except Exception:
            pass
        return n

    # --- read helper for the HTTP side ---
    def reader(self):
        con = sqlite3.connect(self.path, timeout=20)
        con.row_factory = sqlite3.Row
        return con


def purge_before(path, cutoff_ts):
    """Delete historical rows older than cutoff_ts and compact the DB. Returns counts + sizes."""
    cutoff = int(cutoff_ts)
    cut_day = day_floor(cutoff)
    before = os.path.getsize(path) if os.path.exists(path) else 0
    counts = {}
    con = sqlite3.connect(path, timeout=60)
    try:
        targets = [("events", "ts", cutoff), ("hours", "hour", cutoff), ("days", "day", cut_day),
                   ("days_country", "day", cut_day), ("days_src", "day", cut_day), ("days_port", "day", cut_day),
                   ("settings_history", "at", cutoff), ("skynet_actions", "epoch", cutoff),
                   ("ban_counters", "epoch", cutoff), ("aiprot_events", "ts", cutoff),
                   ("router_events", "ts", cutoff), ("app_traffic", "hour", cutoff),
                   ("tailnet_traffic", "ts", cutoff), ("tailnet_hours", "hour", cutoff),
                   ("alert_log", "ts", cutoff)]
        for table, col, val in targets:
            try:
                cur = con.execute("DELETE FROM %s WHERE %s < ?" % (table, col), (val,))
                counts[table] = cur.rowcount or 0
            except Exception:
                counts[table] = 0
        try:
            con.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('last_prune_at', ?)", (str(int(time.time())),))
        except Exception:
            pass
        con.commit()
        try:
            con.execute("VACUUM")
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except Exception:
            pass
    finally:
        con.close()
    after = os.path.getsize(path) if os.path.exists(path) else 0
    return {"counts": counts, "rows": int(sum(counts.values())), "bytes_before": before, "bytes_after": after}
