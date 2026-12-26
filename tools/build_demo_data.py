#!/usr/bin/env python3
"""Build a synthetic ARGUS demo dataset in --out (default /data).

Only public documentation IP ranges, example domains and fake devices are used.
Run by ARGUS when ARGUS_DEMO=1; never point this at a production data folder
unless you intend to replace it with synthetic demo data.
"""
import argparse
import io
import ipaddress
import json
import os
import random
import sqlite3
import struct
import sys
import tarfile
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from store import SCHEMA, DAY, day_floor  # noqa: E402
import dns_service  # noqa: E402

R = random.Random(20261216)
NOW = int(time.time())
HOURLY_FROM = day_floor(NOW - 90 * DAY)
COUNTRY_BLOCKS = {
    "US": "192.0.2.0/26", "DE": "192.0.2.64/26", "NL": "192.0.2.128/26", "CN": "192.0.2.192/26",
    "RU": "198.51.100.0/26", "GB": "198.51.100.64/26", "FR": "198.51.100.128/26", "BR": "198.51.100.192/26",
    "JP": "203.0.113.0/26", "IN": "203.0.113.64/26", "CA": "203.0.113.128/26", "AU": "203.0.113.192/26",
}
COUNTRIES = list(COUNTRY_BLOCKS)
WAN_IP = "198.51.100.250"
LAN_PREFIX = "192.168.50."
CLIENTS = [
    ("AA:11:22:33:44:01", "Demo Laptop", LAN_PREFIX + "10", "wifi", "wlan0", "ap1", -48, "wpa2", 1, 1),
    ("AA:11:22:33:44:02", "Demo Phone", LAN_PREFIX + "11", "wifi", "wlan1", "ap1", -56, "wpa3", 1, 1),
    ("AA:11:22:33:44:03", "Demo Tablet", LAN_PREFIX + "12", "wifi", "wlan0", "ap2", -63, "wpa2", 1, 0),
    ("AA:11:22:33:44:04", "Demo TV", LAN_PREFIX + "20", "wired", "eth1", "", 0, "static", 1, 0),
    ("AA:11:22:33:44:05", "Demo Console", LAN_PREFIX + "21", "wired", "eth2", "", 0, "static", 1, 0),
    ("AA:11:22:33:44:06", "Demo Desktop", LAN_PREFIX + "22", "wired", "eth3", "", 0, "static", 1, 1),
    ("AA:11:22:33:44:07", "Demo Camera", LAN_PREFIX + "30", "wifi", "wlan2", "ap3", -67, "wpa2", 1, 0),
    ("AA:11:22:33:44:08", "Demo Thermostat", LAN_PREFIX + "31", "wifi", "wlan2", "ap3", -71, "wpa2", 1, 0),
    ("AA:11:22:33:44:09", "Demo Speaker", LAN_PREFIX + "32", "wifi", "wlan1", "ap2", -59, "wpa3", 1, 0),
    ("AA:11:22:33:44:0A", "Demo Printer", LAN_PREFIX + "40", "wired", "eth0", "", 0, "static", 1, 0),
    ("AA:11:22:33:44:0B", "Demo NAS", LAN_PREFIX + "41", "wired", "eth0", "", 0, "static", 1, 1),
    ("AA:11:22:33:44:0C", "Demo Guest Phone", LAN_PREFIX + "50", "wifi", "wlan1", "ap1", -62, "wpa2", 0, 1),
    ("AA:11:22:33:44:0D", "Demo New Tablet", LAN_PREFIX + "51", "wifi", "wlan0", "ap2", -55, "wpa3", 0, 0),
    ("AA:11:22:33:44:0E", "Demo Smart Plug", LAN_PREFIX + "60", "wifi", "wlan2", "ap3", -73, "wpa2", 1, 1),
]
IOT_DEVS = [
    (LAN_PREFIX + "30", "AA:11:22:33:44:07", "Demo Camera", "online", 0),
    (LAN_PREFIX + "31", "AA:11:22:33:44:08", "Demo Thermostat", "online", 0),
    (LAN_PREFIX + "32", "AA:11:22:33:44:09", "Demo Speaker", "online", 1),
    (LAN_PREFIX + "60", "AA:11:22:33:44:0E", "Demo Smart Plug", "offline", 1),
    (LAN_PREFIX + "61", "AA:11:22:33:44:0F", "Demo Doorbell", "offline", 0),
]
APPS = [("HTTPS / Web", "Web Browsing"), ("YouTube", "Streaming"), ("Netflix", "Streaming"),
        ("PlayStation Network", "Gaming"), ("Zoom", "Video Calls"), ("Spotify", "Streaming"),
        ("DNS", "Network Services"), ("Software Update", "System")]
PORTS = [22, 23, 53, 80, 123, 161, 389, 443, 445, 993, 1433, 1900, 3306, 3389, 5060, 5353, 5432, 5900, 7547, 8080, 8443]
SERVICES = ["ssh", "telnet", "domain", "http", "ntp", "snmp", "ldap", "https", "smb", "imaps", "mssql", "ssdp", "mysql", "rdp", "sip", "mdns", "postgres", "vnc", "cwmp", "http-alt", "https-alt"]


def ip_int(ip):
    return int(ipaddress.IPv4Address(ip))


def ip_str(i):
    return str(ipaddress.IPv4Address(int(i) & 0xFFFFFFFF))


def block_ips(cc, count=8):
    net = ipaddress.ip_network(COUNTRY_BLOCKS[cc])
    return [str(ip) for ip in list(net.hosts())[:count]]


def ts_iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def make_settings():
    base = {
        "version": "9.1.3", "protectionstatus": "1", "logmode": "1", "loginvalid": "1",
        "iotblocked": "enabled", "iotlogging": "enabled", "logfirewall": "enabled",
        "blacklist1count": "3412", "blacklist2count": "184", "blacklistcountavailable": "1",
        "logsize": "1450", "countrylist": "RU,CN", "lookupcountry": "1",
        "extendedstats": "1", "scriptsha256": "demoseed",
    }
    return "var SkynetSettings = " + json.dumps(base) + ";\nvar SkynetVersion = \"9.1.3\";\n"


def build(out):
    os.makedirs(out, exist_ok=True)
    for fn in ("skynet.db", "skynet.db-wal", "skynet.db-shm"):
        try:
            os.remove(os.path.join(out, fn))
        except FileNotFoundError:
            pass
    db_path = os.path.join(out, "skynet.db")
    con = sqlite3.connect(db_path)
    con.executescript(SCHEMA)
    src_ips = {cc: block_ips(cc, 8) for cc in COUNTRIES}
    all_sources = [ip for cc in COUNTRIES for ip in src_ips[cc]]

    # meta
    con.executemany("INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)", [
        ("source_max_ts", str(NOW)), ("clients_seeded_at", str(NOW - 40 * DAY)),
        ("last_prune_at", str(NOW)),
    ])

    # events: last 30 days, kinds 1-5
    ev_rows = []
    rid = 1
    detail_start = day_floor(NOW - 30 * DAY)

    def add_event(ts, kind, src, dst, proto, sport, dport, length, inif, outif, mac, flags, icmp_t=None, icmp_c=None):
        nonlocal rid
        ev_rows.append((rid, 1, ts, kind, ip_int(src) if isinstance(src, str) else int(src),
                        ip_int(dst) if isinstance(dst, str) else int(dst), proto, sport, dport, length,
                        inif, outif, bytes.fromhex(mac.replace(":", "")) if mac else None, flags, icmp_t, icmp_c, ts))
        rid += 1

    # inbound blocks: country source pools; some scanners
    for i in range(3600):
        # recent-weighted timestamps
        age = int((R.random() ** 1.7) * 30 * DAY)
        ts = max(detail_start + 60, NOW - age)
        cc = R.choice(COUNTRIES)
        src = R.choice(src_ips[cc])
        dport = R.choice(PORTS)
        proto = 1 if dport in (123, 161) and R.random() < 0.3 else (17 if R.random() < 0.25 else 6)
        add_event(ts, 1, src, WAN_IP, proto, R.randint(1024, 65535), dport, R.randint(40, 1500),
                  "eth0", "", None, R.choice([0x02, 0x12, 0x18, 0x10]) if proto == 6 else 0,
                  R.randint(0, 3) if proto == 1 else None, 0 if proto == 1 else None)
    # scanners: sources with >= 50 ports
    for cc in ("RU", "CN", "NL"):
        for src in src_ips[cc][:2]:
            for p in range(50):
                ts = NOW - R.randint(60, 7 * DAY)
                add_event(ts, 1, src, WAN_IP, 6, R.randint(1024, 65535), PORTS[p % len(PORTS)] if p < len(PORTS) else 1000 + p,
                          R.randint(60, 120), "eth0", "", None, 0x02)
    # outbound blocks from LAN clients
    for i in range(380):
        ts = NOW - int((R.random() ** 1.5) * 30 * DAY)
        mac, name, ip, *_ = R.choice(CLIENTS)
        dst = R.choice([src_ips["US"][0], src_ips["DE"][0], src_ips["NL"][0], "198.51.100.200", "203.0.113.250"])
        add_event(ts, 2, ip, dst, R.choice([6, 6, 17]), R.randint(1024, 65535), R.choice([80, 443, 8080, 53, 123]),
                  R.randint(50, 900), "br0", "eth0", mac, 0x18)
    # invalid
    for i in range(60):
        ts = NOW - R.randint(60, 20 * DAY)
        add_event(ts, 3, R.choice(all_sources), WAN_IP, 6, R.randint(1024, 65535), R.choice(PORTS),
                  R.randint(40, 120), "eth0", "", None, 0x04)
    # IoT blocks
    for i in range(220):
        ts = NOW - int((R.random() ** 1.4) * 30 * DAY)
        ip, mac, name, state, blocked = R.choice(IOT_DEVS)
        add_event(ts, 4, ip, R.choice(["198.51.100.10", "203.0.113.10", "192.0.2.10"]), R.choice([6, 17]),
                  R.randint(1024, 65535), R.choice([80, 443, 53, 123, 8883]), R.randint(40, 500),
                  "br0", "eth0", mac, 0x18)
    # firewall/list drops kind 5
    for i in range(900):
        ts = NOW - int((R.random() ** 1.3) * 30 * DAY)
        cc = R.choice(COUNTRIES)
        src = R.choice(src_ips[cc])
        add_event(ts, 5, src, WAN_IP, R.choice([6, 17]), R.randint(1024, 65535), R.choice(PORTS),
                  R.randint(40, 200), "eth0", "", None, 0x02)
    con.executemany("INSERT INTO events(router_id,generation,ts,kind,src,dst,proto,sport,dport,len,inif,outif,mac,flags,icmp_type,icmp_code,captured_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", ev_rows)

    # hourly rollups: 90 days
    hour_rows = []
    for h in range(HOURLY_FROM, day_floor(NOW) + 24 * 3600, 3600):
        age_days = (NOW - h) / DAY
        diurnal = 0.65 + 0.35 * abs((h % 86400) / 43200 - 1)
        rec = {1: int(R.randint(10, 80) * diurnal), 2: int(R.randint(1, 12) * diurnal),
               3: R.randint(0, 3), 4: int(R.randint(1, 15) * diurnal), 5: int(R.randint(20, 160) * diurnal)}
        for kind, hits in rec.items():
            hour_rows.append((h, kind, hits, hits * R.randint(70, 850)))
    con.executemany("INSERT INTO hours(hour,kind,hits,bytes) VALUES(?,?,?,?)", hour_rows)

    # daily rollups and dimension rollups: 120 days
    dstart = day_floor(NOW - 120 * DAY)
    day_rows, dc_rows, ds_rows, dp_rows = [], [], [], []
    for d in range(dstart, day_floor(NOW) + 1, DAY):
        trend = 0.85 + 0.3 * (((NOW - d) / DAY) % 14) / 14
        for kind in (1, 2, 3, 4, 5):
            hits = int(({"1": 3600, "2": 420, "3": 50, "4": 230, "5": 1200}[str(kind)]) * trend / 30)
            day_rows.append((d, kind, hits, hits * R.randint(80, 700)))
        for cc in COUNTRIES:
            if R.random() < 0.8:
                dc_rows.append((d, 1, cc, R.randint(2, 80), R.randint(1, 12)))
        for src in all_sources[:36]:
            if R.random() < 0.45:
                ds_rows.append((d, 1, ip_int(src), R.randint(1, 35)))
        for p in PORTS[:12]:
            dp_rows.append((d, 1, p, R.randint(1, 120)))
    con.executemany("INSERT OR REPLACE INTO days(day,kind,hits,bytes) VALUES(?,?,?,?)", day_rows)
    con.executemany("INSERT OR REPLACE INTO days_country(day,kind,cc,hits,ips) VALUES(?,?,?,?,?)", dc_rows)
    con.executemany("INSERT OR REPLACE INTO days_src(day,kind,src,hits) VALUES(?,?,?,?)", ds_rows)
    con.executemany("INSERT OR REPLACE INTO days_port(day,kind,dport,hits) VALUES(?,?,?,?)", dp_rows)

    # settings history: 3 snapshots
    s1 = {"version": "9.1.2", "protectionstatus": "1", "logmode": "1", "loginvalid": "1", "iotblocked": "enabled",
          "iotlogging": "enabled", "logfirewall": "enabled", "blacklist1count": "3200", "blacklist2count": "170",
          "countrylist": "RU,CN", "lookupcountry": "1", "extendedstats": "1", "scriptsha256": "demo1"}
    s2 = dict(s1, version="9.1.3", blacklist1count="3350", blacklist2count="181", scriptsha256="demo2")
    s3 = dict(s2, blacklist1count="3412", blacklist2count="184", logmode="2", iotlogging="enabled", scriptsha256="demo3")
    for idx, st in enumerate((s1, s2, s3)):
        at = NOW - (40 - idx * 18) * DAY
        txt = "var SkynetSettings = " + json.dumps(st) + ";\nvar SkynetVersion = \"" + st["version"] + "\";\n"
        con.execute("INSERT INTO settings_history(at,sha,json) VALUES(?,?,?)", (at, "demo-sha-" + str(idx), txt))

    # feeds / countries / rules / aiprotect
    feeds = [
        ("firehol_level1.netset", "https://example.com/lists/firehol_level1.netset", 1, "current", 2412, NOW - 3600, 1, NOW - 3 * DAY, NOW - 3600),
        ("firehol_level2.netset", "https://example.com/lists/firehol_level2.netset", 1, "current", 1088, NOW - 3600, 1, NOW - 5 * DAY, NOW - 3600),
        ("malwaredomainlist.netset", "https://example.com/lists/malwaredomainlist.netset", 1, "cached", 654, NOW - 7200, 0, NOW - 8 * DAY, NOW - 7200),
        ("blocklist_de.netset", "https://example.com/lists/blocklist_de.netset", 1, "current", 912, NOW - 3600, 1, NOW - 2 * DAY, NOW - 3600),
    ]
    con.executemany("INSERT INTO skynet_feeds(name,url,enabled,state,entries,checked,success,changed,captured_at) VALUES(?,?,?,?,?,?,?,?,?)", feeds)
    countries = [(cc, "https://example.com/zones/" + cc.lower() + ".zone", "current" if cc not in ("RU",) else "cached",
                  1000 + i * 77, NOW - 3600, 1, NOW - 4 * DAY, NOW - 3600) for i, cc in enumerate(COUNTRIES)]
    con.executemany("INSERT INTO skynet_countries(code,url,state,entries,checked,success,changed,captured_at) VALUES(?,?,?,?,?,?,?,?)", countries)
    rules = [
        ("manual-1", "manual", "ban", "ip", "", "198.51.100.250/32", "Demo manual block", "198.51.100.250", 1, "active", NOW - 2 * DAY, NOW - 30 * DAY, None, NOW - 3600),
        ("manual-2", "manual", "ban", "ip", "", "203.0.113.77/32", "Demo scanner", "203.0.113.77", 1, "active", NOW - 3 * DAY, NOW - 20 * DAY, None, NOW - 3600),
        ("manual-3", "manual", "allow", "ip", "", "192.0.2.10/32", "Demo office", "192.0.2.10", 1, "active", NOW - 5 * DAY, None, None, NOW - 3600),
        ("manual-4", "manual", "ban", "range", "", "198.51.100.128/26", "Demo bad range", "198.51.100.128/26", 1, "active", NOW - 6 * DAY, None, None, NOW - 3600),
        ("feed-1", "feed", "ban", "list", "", "firehol_level1.netset", "Demo feed", "firehol_level1", 2412, "active", NOW - 9 * DAY, None, None, NOW - 3600),
    ]
    con.executemany("INSERT INTO skynet_rules(id,kind,action,type,target,entry,comment,display,count,state,created,expires,resolved,captured_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rules)
    domains = [
        ("malware-demo.example", "positive", "198.51.100.20"), ("phish-demo.example", "positive", "203.0.113.20"),
        ("tracker-demo.example", "neutral", "192.0.2.20"), ("ads-demo.example", "positive", "198.51.100.21"),
        ("c2-demo.example", "positive", "203.0.113.21"), ("updates-demo.example", "neutral", "192.0.2.21"),
        ("cdn-demo.example", "neutral", "192.0.2.22"), ("botnet-demo.example", "positive", "198.51.100.22"),
        ("news-demo.example", "neutral", "203.0.113.22"), ("vuln-demo.example", "positive", "192.0.2.23"),
    ]
    aip = [(d, NOW - 20 * DAY, NOW - R.randint(3600, 12 * DAY), v, ips, "{}", NOW - 3600) for d, v, ips in domains]
    con.executemany("INSERT INTO aiprotect(domain,first_seen,last_seen,verdict,ips,meta,captured_at) VALUES(?,?,?,?,?,?,?)", aip)

    # aiprot_events
    ai_rows = []
    for i in range(240):
        ts = NOW - int((R.random() ** 1.3) * 30 * DAY)
        mac, name, ip, *_ = R.choice(CLIENTS)
        typ = R.choice([1, 2, 2, 3])
        d = R.choice(domains)[0]
        ai_rows.append(("ai-fp-%d" % i, ts, typ, mac, ip, d, str(typ), R.choice(["H", "M", "L"]), "outbound", "evt-%d" % i, ts))
    con.executemany("INSERT INTO aiprot_events(fp,ts,type,mac,src,dst,cat_id,severity,dir,eid,captured_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)", ai_rows)

    # router clients
    for mac, name, ip, conn, ifname, ap, rssi, auth, seed, online in CLIENTS:
        fs = NOW - (R.randint(1, 20) * DAY if not seed else R.randint(45, 120) * DAY)
        ls = NOW - (R.randint(60, 3600) if online else R.randint(3600, 4 * DAY))
        con.execute("INSERT INTO router_clients(mac,name,ip,hostname,conn,ifname,ap,rssi,auth,online,first_seen,last_seen,seed) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (mac, name, ip, name.lower().replace(" ", "-") + ".demo.example", conn, ifname, ap, rssi, auth, int(online), fs, ls, seed))

    # skynet IoT
    con.executemany("INSERT INTO skynet_iot(ip,mac,name,state,blocked,captured_at) VALUES(?,?,?,?,?,?)",
                    [(ip, mac, name, state, blocked, NOW - 3600) for ip, mac, name, state, blocked in IOT_DEVS])

    # router syslog events
    re_rows = []
    for i in range(160):
        ts = NOW - int((R.random() ** 1.3) * 30 * DAY)
        cat = R.choice(["auth", "network", "skynet", "system", "aiprotection", "other"])
        if cat == "auth":
            msg = R.choice(["kernel: login attempt failed from 203.0.113.%d" % R.randint(2, 60),
                            "httpd: invalid login from 198.51.100.%d" % R.randint(2, 60),
                            "sshd: authentication failed for demo from 192.0.2.%d" % R.randint(2, 60)])
            sev = "warning"
        elif cat == "system":
            msg = R.choice(["rc_service: ntp restart", "kernel: reboot requested", "firmware upgrade check complete",
                            "system: service restart (demo)"])
            sev = "info"
        elif cat == "skynet":
            msg = R.choice(["Skynet: feed refresh complete", "Skynet: saved ban counters", "Skynet: country list updated", "Skynet: firewall reloaded"])
            sev = "info"
        elif cat == "network":
            msg = R.choice(["dhcpd: DHCPACK to 192.168.50.%d" % R.randint(10, 60), "WAN link up", "WLAN client associated"])
            sev = "info"
        elif cat == "aiprotection":
            msg = "AiProtection: blocked demo-malware-demo.example"
            sev = "warning"
        else:
            msg = "kernel: demo event %d" % i
            sev = "info"
        re_rows.append(("re-fp-%d" % i, ts, cat, sev, msg, ts))
    con.executemany("INSERT INTO router_events(fp,ts,category,severity,message,captured_at) VALUES(?,?,?,?,?,?)", re_rows)

    # app traffic: last 30 days at 6-hour buckets
    app_rows = []
    client_macs = [(m, n) for m, n, *_ in CLIENTS[:10]]
    for d in range(day_floor(NOW - 30 * DAY), day_floor(NOW) + 1, DAY):
        for hh in (0, 6, 12, 18):
            hour = d + hh * 3600
            if hour > NOW:
                continue
            for mac, name in client_macs[-6:]:
                for app, cat in R.sample(APPS, 4):
                    tx = R.randint(10000, 900000)
                    rx = R.randint(50000, 5000000)
                    app_rows.append((mac, app, cat, hour, tx, rx))
    con.executemany("INSERT OR REPLACE INTO app_traffic(mac,app,cat,hour,tx,rx) VALUES(?,?,?,?,?,?)", app_rows)

    # skynet actions
    for i in range(32):
        ts = NOW - int((R.random() ** 1.2) * 40 * DAY)
        origin = R.choice(["webui", "menu", "cron", "ssh"])
        op = R.choice(["update", "restart", "refresh", "ban", "unban", "whitelist", "save"])
        area = R.choice(["Skynet", "Firewall", "Malware", "Country", "Manual"])
        target = R.choice(["firehol_level1.netset", "RU", "198.51.100.250", "203.0.113.77", "all"])
        result = "success" if R.random() > 0.12 else "failed"
        entries = R.choice(["2412 entries", "1 entry", "country zone", "feed refresh", "36 entries"])
        detail = "Demo %s by %s: %s (%s)" % (op, origin, target, entries)
        con.execute("INSERT INTO skynet_actions(fingerprint,epoch,time,origin,result,area,operation,target,entries,detail,txn,first_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("act-fp-%d" % i, ts, ts_iso(ts), origin, result, area, op, target, entries, detail, "demo-txn-%d" % i, ts))

    # ban counters
    for i in range(26):
        ts = NOW - (30 - i) * DAY
        ips = 2500 + i * 36 + R.randint(0, 20)
        ranges = 120 + i * 2 + R.randint(0, 4)
        con.execute("INSERT INTO ban_counters(fingerprint,epoch,time,ips,ranges,inbound,outbound,text) VALUES(?,?,?,?,?,?,?,?)",
                    ("ban-fp-%d" % i, ts, ts_iso(ts), ips, ranges, 14000 + i * 900, 380 + i * 25, "Demo counters"))

    # tailnet traffic / hours
    peers = [("demo-laptop", "192.168.50.10"), ("demo-phone", "192.168.50.11"), ("demo-nas", "192.168.50.41"), ("demo-tablet", "192.168.50.12")]
    tt_rows, th_rows = [], []
    for h in range(day_floor(NOW - 60 * DAY), day_floor(NOW) + 1, DAY):
        for key, _ in peers:
            for blk in (0, 12):
                hour = h + blk * 3600
                if hour > NOW:
                    continue
                rx = R.randint(200000, 3000000)
                tx = R.randint(100000, 1800000)
                tt_rows.append((hour, key, key.replace("-", " "), rx, tx, 1))
                th_rows.append((hour, key, key.replace("-", " "), rx, tx))
    con.executemany("INSERT OR REPLACE INTO tailnet_traffic(ts,key,hostname,rx_delta,tx_delta,online) VALUES(?,?,?,?,?,?)", tt_rows)
    con.executemany("INSERT OR REPLACE INTO tailnet_hours(hour,key,hostname,rx,tx) VALUES(?,?,?,?,?)", th_rows)
    con.commit()
    con.close()

    # JSON data files
    def wjson(name, obj):
        with open(os.path.join(out, name), "w") as fh:
            json.dump(obj, fh, indent=1)

    wjson("status.json", {"ok": True, "last_attempt": NOW, "last_success": NOW, "error": None})
    wjson("config.json", {
        "router_host": "192.168.50.1", "ssh_port": 22, "ssh_user": "demo", "ssh_key": "/ssh/argus_key",
        "skynet_dir": "/mnt/demo/skynet", "pull_interval": 30, "lists_interval": 1800, "retention_days": 365,
        "auto_cleanup": True, "connection_mode": "pull", "shodan_enabled": True, "update_check": True,
        "push_url": "", "push_token": "",
    })
    wjson("router.json", {
        "model": "RT-DEMO-AX", "firmware": "3006.102.9_0", "uptime": 142560, "skynet_version": "9.1.3",
        "tailmon_version": "1.4.2",
        "lan_ip": "192.168.50.1", "lan_proto": "static", "wan_mode": "failover", "wan_mode_raw": "fo",
        "dualwan": [1],
        "wans": [
            {"ifname": "wan0", "proto": "dhcp", "connected": True, "primary": True, "active": True,
             "gateway": "198.51.100.1", "dns": ["198.51.100.2", "198.51.100.3"], "ip": WAN_IP},
            {"ifname": "wan1", "proto": "dhcp", "connected": False, "primary": False, "active": False,
             "gateway": "", "dns": [], "ip": ""},
        ],
        "ddns": "demo-router.example", "routes": ["192.168.50.0/24"], "at": NOW,
    })
    wjson("router_extras.json", {
        "at": NOW, "rule_version": "2.538", "rule_time": NOW - 3 * DAY,
        "nvram": {"wrs_protect_enable": "1", "wrs_mals_enable": "1", "wrs_cc_enable": "1", "wrs_vp_enable": "1",
                  "wrs_enable": "0", "wrs_app_enable": "0", "bwdpi_sig_ver": "2.538", "bwdpi_dpi_ver": "1.0.12",
                  "TM_EULA": "1", "wrs_mail_bit": "0"},
    })
    wjson("shodan.json", {"ip": WAN_IP, "at": NOW, "source": "internetdb", "status": "indexed",
                          "ports": [443, 8443], "hostnames": ["demo-router.example"], "cpes": [],
                          "tags": ["web"], "vulns": []})
    wjson("skynet_update.json", {"checked_at": NOW, "ok": True, "installed": "9.1.3", "latest": "9.1.3",
                                 "latest_date": "04/12/2026", "error": None, "update_available": False})
    wjson("tailmon_update.json", {"checked_at": NOW, "ok": True, "installed": "1.4.2", "latest": "1.4.2",
                                  "error": None, "update_available": False})
    wjson("merlin_update.json", {"checked_at": NOW, "ok": True, "model": "RT-DEMO-AX",
                                 "installed": "3006.102.9_0", "latest": "3006.102.9_0",
                                 "filename": "RT-DEMO-AX_3006_102.9_0_nand_squashfs.pkgtb",
                                 "error": None, "update_available": False})
    ver = "demo"
    try:
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "VERSION")) as fh:
            ver = fh.read().strip() or ver
    except Exception:
        pass
    wjson("argus_update.json", {"checked_at": NOW, "ok": True, "current": ver, "latest": ver,
                                "url": "https://github.com/theorangedynamo/argus/releases",
                                "latest_date": "", "error": None, "update_available": False})
    # Synthetic DNS filtering data (AdGuard Home shape; no live credentials).
    dns_db = os.path.join(out, "dns.db")
    if os.path.exists(dns_db):
        os.remove(dns_db)
    dcon = sqlite3.connect(dns_db)
    dcon.executescript(dns_service.SCHEMA)
    dns_rows = []
    dns_domains = [("ads.example", "blocked", "FilteredBlackList", "AdGuard DNS filter", "||ads.example^"),
                   ("tracker.example", "blocked", "FilteredBlackList", "HaGeZi Pro", "||tracker.example^"),
                   ("telemetry.example", "blocked", "FilteredBlackList", "HaGeZi Pro", "||telemetry.example^"),
                   ("metrics.example", "blocked", "FilteredBlackList", "Threat Intelligence Feeds", "||metrics.example^"),
                   ("cdn.example", "allowed", "NotFilteredNotFound", "", ""),
                   ("portal.example", "rewrite", "Rewrite", "", "portal.example -> 192.168.50.1")]
    dns_clients = [("192.168.50.10", "demo-laptop"), ("192.168.50.11", "demo-phone"), ("192.168.50.41", "demo-nas"), ("192.168.50.12", "demo-tablet")]
    for i in range(240):
        ts = NOW - R.randint(0, 2 * DAY)
        domain, verdict, reason, fname, rule = dns_domains[R.randrange(len(dns_domains))]
        cip, cname = dns_clients[R.randrange(len(dns_clients))]
        key = "demo-dns-%d" % i
        dns_rows.append(("adguard", ts, cip, cname, domain, R.choice(["A", "AAAA", "HTTPS"]), verdict, reason,
                         fname, rule,                         "0.0.0.0" if verdict == "blocked" else ("192.168.50.1" if verdict == "rewrite" else "192.0.2.10"),
                         "https://dns.example/dns-query" if verdict != "blocked" else "", float(R.randint(1, 40)), key))
    dcon.executemany("INSERT OR IGNORE INTO dns_queries(source,ts,client_ip,client_name,domain,qtype,verdict,reason,"
                     "filter_name,rule_text,answer,upstream,elapsed_ms,event_key) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", dns_rows)
    stats_demo = {"num_dns_queries": 128450, "num_blocked_filtering": 8432,
                  "top_blocked_domains": [{"ads.example": 4210}, {"tracker.example": 2140}, {"telemetry.example": 1260}, {"metrics.example": 822}],
                  "top_queried_domains": [{"portal.example": 18200}, {"cdn.example": 12400}, {"apps.example": 9800}],
                  "top_clients": [{"192.168.50.10": 52400}, {"192.168.50.11": 31200}, {"192.168.50.41": 18800}, {"192.168.50.12": 12050}]}
    dcon.execute("INSERT OR REPLACE INTO dns_meta(key,value) VALUES('stats',?)", (json.dumps(stats_demo),))
    dcon.execute("INSERT OR REPLACE INTO dns_meta(key,value) VALUES('stats_at',?)", (str(NOW),))
    dcon.execute("INSERT OR REPLACE INTO dns_meta(key,value) VALUES('status',?)", (json.dumps({"last_poll": NOW, "last_ok": NOW, "last_error": "", "version": "v1.0.0", "running": True, "protection_enabled": True}),))
    dcon.commit()
    dcon.close()
    wjson("dns.json", {"enabled": True, "provider": "adguard", "url": "https://adguard.example", "username": "demo",
                       "password": "", "poll_interval": 60, "raw_retention_days": 90, "store_allowed": False})
    wjson("agh_update.json", {"checked_at": NOW, "ok": True, "current": "v1.0.0", "latest": "1.0.0",
                              "url": "https://github.com/AdguardTeam/AdGuardHome/releases", "published_at": "",
                              "error": None, "update_available": False})
    tailnet = {
        "backend_state": "Running", "version": "demo-1.0", "available": True, "source": "router-ssh",
        "collected_at": NOW, "router_host": "192.168.50.1", "sample_dt": 60,
        "tailnet": {"suffix": "demo-tailnet.ts.net", "magic_dns": True},
        "self": {"hostname": "RT-DEMO-AX", "dns_name": "rt-demo-ax.demo-tailnet.ts.net",
                 "ips": ["100.64.0.10", "fd7a:115c:a1e0::10"], "ip": "100.64.0.10", "os": "linux",
                 "online": True, "last_seen": None, "created": NOW - 100 * DAY, "tags": [], "routes": ["192.168.50.0/24"],
                 "exit_node": False, "exit_node_option": True, "relay": "iad", "rx_bytes": 0, "tx_bytes": 0},
        "peers": [
            {"hostname": "Demo Laptop", "dns_name": "demo-laptop.demo-tailnet.ts.net", "ips": ["100.64.0.11"],
             "ip": "100.64.0.11", "os": "windows", "online": True, "last_seen": NOW - 120, "created": NOW - 60 * DAY,
             "tags": [], "routes": [], "exit_node": False, "exit_node_option": False, "relay": "iad",
             "rx_bytes": 34000000, "tx_bytes": 12000000, "key": "demo-laptop", "rx_delta": 0, "tx_delta": 0},
            {"hostname": "Demo Phone", "dns_name": "demo-phone.demo-tailnet.ts.net", "ips": ["100.64.0.12"],
             "ip": "100.64.0.12", "os": "android", "online": True, "last_seen": NOW - 60, "created": NOW - 45 * DAY,
             "tags": [], "routes": [], "exit_node": False, "exit_node_option": False, "relay": "iad",
             "rx_bytes": 9800000, "tx_bytes": 5100000, "key": "demo-phone", "rx_delta": 0, "tx_delta": 0},
            {"hostname": "Demo NAS", "dns_name": "demo-nas.demo-tailnet.ts.net", "ips": ["100.64.0.13"],
             "ip": "100.64.0.13", "os": "linux", "online": True, "last_seen": NOW - 30, "created": NOW - 80 * DAY,
             "tags": ["server"], "routes": [], "exit_node": False, "exit_node_option": False, "relay": "iad",
             "rx_bytes": 78000000, "tx_bytes": 42000000, "key": "demo-nas", "rx_delta": 0, "tx_delta": 0},
            {"hostname": "Demo Tablet", "dns_name": "demo-tablet.demo-tailnet.ts.net", "ips": ["100.64.0.14"],
             "ip": "100.64.0.14", "os": "android", "online": False, "last_seen": NOW - 3 * 3600, "created": NOW - 30 * DAY,
             "tags": [], "routes": [], "exit_node": False, "exit_node_option": False, "relay": "iad",
             "rx_bytes": 2200000, "tx_bytes": 910000, "key": "demo-tablet", "rx_delta": 0, "tx_delta": 0},
        ],
        "health": [],
    }
    cs_decisions = [
        {"id": 1, "uuid": "demo-cs-1", "origin": "crowdsecurity/http-probing", "type": "ban",
         "scope": "Ip", "value": "203.0.113.10", "duration": "4h", "until": "4h",
         "until_ts": NOW + 4 * 3600, "scenario": "crowdsecurity/http-probing", "simulated": False, "active": True},
        {"id": 2, "uuid": "demo-cs-2", "origin": "crowdsecurity/http-bad-user-agent", "type": "ban",
         "scope": "Range", "value": "198.51.100.64/26", "duration": "24h", "until": "24h",
         "until_ts": NOW + 24 * 3600, "scenario": "crowdsecurity/http-bad-user-agent", "simulated": False, "active": True},
        {"id": 3, "uuid": "demo-cs-3", "origin": "crowdsecurity/http-crawl-non_statics", "type": "captcha",
         "scope": "Ip", "value": "192.0.2.55", "duration": "1h", "until": "1h",
         "until_ts": NOW + 3600, "scenario": "crowdsecurity/http-crawl-non_statics", "simulated": True, "active": True},
    ]
    cs_summary = {"total": 3, "ips": 2, "ranges": 1, "simulated": 1,
                  "by_type": [{"name": "ban", "count": 2}, {"name": "captcha", "count": 1}],
                  "by_scope": [{"name": "Ip", "count": 2}, {"name": "Range", "count": 1}],
                  "top_scenarios": [{"name": "crowdsecurity/http-probing", "count": 1},
                                    {"name": "crowdsecurity/http-bad-user-agent", "count": 1},
                                    {"name": "crowdsecurity/http-crawl-non_statics", "count": 1}]}
    wjson("crowdsec.json", {"enabled": True, "url": "https://crowdsec.example", "api_key": "demo-crowdsec-key",
                            "poll_interval": 60, "metrics_url": ""})
    wjson("crowdsec_update.json", {"checked_at": NOW, "ok": True, "installed": "1.8.3", "latest": "1.8.3",
                                   "url": "https://github.com/crowdsecurity/crowdsec/releases/tag/v1.8.3",
                                   "latest_date": "2026-12-08T00:00:00Z", "metrics_url": "https://crowdsec.example:6060/metrics",
                                   "error": None, "update_available": False})
    wjson("crowdsec_cache.json", {"version": 1, "status": {"last_poll": NOW, "last_ok": NOW, "last_error": "", "count": 3},
                                  "summary": cs_summary, "decisions": cs_decisions, "updated_at": NOW})
    wjson("tailscale.json", tailnet)
    wjson("tailnet_router.json", tailnet)

    # country-zone map (custom synthetic zones; public ipdeny format)
    with tarfile.open(os.path.join(out, "ipdeny-zones.tar.gz"), "w:gz") as tf:
        for cc, cidr in COUNTRY_BLOCKS.items():
            data = (cidr + "\n").encode()
            ti = tarfile.TarInfo(cc.lower() + ".zone")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        # exclude ZZ; no catch-all

    # lists matcher files (synthetic feed + country zones)
    ldir = os.path.join(out, "lists")
    os.makedirs(os.path.join(ldir, "countries"), exist_ok=True)
    with open(os.path.join(ldir, "firehol_level1.netset"), "w") as fh:
        fh.write("198.51.100.0/26\n192.0.2.192/26\n")
    with open(os.path.join(ldir, "firehol_level2.netset"), "w") as fh:
        fh.write("203.0.113.0/26\n")
    with open(os.path.join(ldir, "malwaredomainlist.netset"), "w") as fh:
        fh.write("203.0.113.128/26\n")
    for cc, cidr in COUNTRY_BLOCKS.items():
        with open(os.path.join(ldir, "countries", cc.lower() + ".zone"), "w") as fh:
            fh.write(cidr + "\n")
    os.makedirs(os.path.join(ldir, "rules"), exist_ok=True)
    with open(os.path.join(ldir, "rules", ".reasons"), "w") as fh:
        fh.write("198.51.100.250/32\tManual block\n203.0.113.77/32\tManual scanner\n")
    print("demo data generated in", out)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="/data")
    args = ap.parse_args()
    build(args.out)
