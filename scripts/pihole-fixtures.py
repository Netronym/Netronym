#!/usr/bin/env python3
"""Writes tests/fixtures/pihole/: synthetic Pi-hole exports for the import tests.

The files are written here, not exported from a real Pi-hole, so they hold no text that
Pi-hole's authors wrote (Pi-hole's own files are licensed EUPL-1.2). They have the shape of a
v6 Teleporter archive (a zip of /etc/pihole), a v5 Teleporter archive (a tar.gz of JSON tables
and configuration files) and a v5 configuration folder (/etc/pihole and /etc/dnsmasq.d), with
the settings, groups, clients, lists and domains the tests in
crates/netronym-import/src/pihole/tests.rs check. Output is deterministic.
scripts/pihole-fixture.sh and scripts/pihole5-fixture.sh make exports of a real Pi-hole to
compare with.

Usage: scripts/pihole-fixtures.py [OUTPUT_DIR]   (default: tests/fixtures/pihole)
"""
import gzip
import hashlib
import io
import json
import os
import sqlite3
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "tests/fixtures/pihole"
PASSWORD = "fixture password"
MTIME = 1767225600  # 2026-01-01T00:00:00Z
ADDED = 1798000000


def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def balloon_sha256(s_cost: int, t_cost: int, password: bytes, salt: bytes) -> bytes:
    """Balloon hashing with SHA-256 and delta 3 (the scheme of Pi-hole v6's password hashes)."""
    cnt = 0

    def nxt() -> bytes:
        nonlocal cnt
        cnt += 1
        return (cnt - 1).to_bytes(8, "little")

    buf = [b""] * s_cost
    buf[0] = sha256(nxt(), password, salt)
    for i in range(1, s_cost):
        buf[i] = sha256(nxt(), buf[i - 1])
    for i in range(t_cost):
        for j in range(s_cost):
            prev = buf[j - 1] if j > 0 else buf[s_cost - 1]
            buf[j] = sha256(nxt(), prev, buf[j])
            for k in range(3):
                ints = i.to_bytes(8, "little") + j.to_bytes(8, "little") + k.to_bytes(8, "little")
                block = sha256(nxt(), salt, sha256(ints))
                other = int.from_bytes(block, "little") % s_cost
                buf[j] = sha256(nxt(), buf[j], buf[other])
    return buf[s_cost - 1]


def v6_password_hash() -> str:
    import base64

    salt = bytes(range(0x40, 0x50))
    digest = balloon_sha256(1024, 32, PASSWORD.encode(), salt)
    b64 = lambda b: base64.b64encode(b).decode()
    return f"$BALLOON-SHA256$v=1$s=1024,t=32${b64(salt)}${b64(digest)}"


def v5_password_hash() -> str:
    first = sha256(PASSWORD.encode()).hex()
    return sha256(first.encode()).hex()


# Pi-hole's gravity tables. Rows: (id, group ids) etc. are kept in the same shape as the real
# database: ids, a type per domain, and join tables.
def group(i, enabled, name, desc):
    return dict(id=i, enabled=enabled, name=name, date_added=ADDED, date_modified=ADDED, description=desc)


def adlist(i, url, enabled, comment, kind=0):
    return dict(id=i, address=url, enabled=enabled, date_added=ADDED, date_modified=ADDED,
                comment=comment, date_updated=None, number=0, invalid_domains=0, status=0,
                abp_entries=0, type=kind)


def domain(i, kind, name, enabled=1, comment=None):
    return dict(id=i, type=kind, domain=name, enabled=enabled, date_added=ADDED,
                date_modified=ADDED, comment=comment)


def client(i, ip, comment):
    return dict(id=i, ip=ip, date_added=ADDED, date_modified=ADDED, comment=comment)


L = "https://lists.fixture.test"
V5 = dict(
    group=[group(0, 1, "Default", "built-in group"), group(1, 1, "kids", "children"),
           group(2, 1, "iot", "devices")],
    adlist=[adlist(1, f"{L}/default.txt", 1, "default list"),
            adlist(2, f"{L}/everyone.txt", 1, "everyone"),
            adlist(3, f"{L}/kids.txt", 1, "kids only")],
    client=[client(1, "10.89.77.50", "kid laptop"), client(2, "10.89.77.0/28", "iot subnet")],
    domainlist=[domain(1, 1, "blocked.fixture.test", comment="default"),
                domain(2, 1, "iot-only.fixture.test"),
                domain(3, 3, "^ads[0-9]*\\.fixture\\.test$"),
                domain(4, 3, "(\\.|^)games\\.fixture\\.test$"),
                domain(5, 0, "ads7.fixture.test"),
                domain(6, 2, "^good[0-9]+\\.games\\.fixture\\.test$")],
    adlist_by_group=[(1, 0), (2, 0), (3, 1)],
    domainlist_by_group=[(1, 0), (3, 0), (5, 0), (4, 1), (6, 1), (1, 1), (2, 2)],
    client_by_group=[(2, 0), (1, 1), (2, 2)],
)
V6 = dict(
    group=V5["group"] + [group(3, 0, "paused", "a disabled group")],
    adlist=[adlist(1, f"{L}/default.txt", 1, "starter list"),
            adlist(2, f"{L}/everyone.txt", 1, "everyone"),
            adlist(3, f"{L}/kids.txt", 1, "kids only"),
            adlist(4, f"{L}/off.txt", 0, "switched off"),
            adlist(5, f"{L}/allow.txt", 1, "allow list", kind=1)],
    client=V5["client"] + [client(3, "aa:bb:cc:dd:ee:01", "tablet"),
                           client(4, "laptop.lan", "by name"),
                           client(5, ":eth1", "by interface")],
    domainlist=[domain(1, 1, "blocked.fixture.test", comment="default"),
                domain(2, 1, "iot-only.fixture.test"),
                domain(3, 1, "off.fixture.test", enabled=0),
                domain(4, 3, "^ads[0-9]*\\.fixture\\.test$"),
                domain(5, 3, "(\\.|^)games\\.fixture\\.test$", comment="kids games"),
                domain(6, 3, "^v6only\\.fixture\\.test$;querytype=AAAA"),
                domain(7, 0, "ads7.fixture.test"),
                domain(8, 2, "^good[0-9]+\\.games\\.fixture\\.test$"),
                domain(9, 1, "paused.fixture.test")],
    adlist_by_group=[(1, 0), (2, 0), (4, 0), (5, 0), (2, 1), (3, 1), (2, 2)],
    domainlist_by_group=[(1, 0), (3, 0), (4, 0), (6, 0), (7, 0), (1, 1), (4, 1), (5, 1), (8, 1),
                         (2, 2), (4, 2), (9, 3)],
    client_by_group=[(1, 1), (2, 0), (2, 2), (3, 1), (3, 2), (4, 1), (5, 2)],
)

SCHEMA = {
    "group": 'id INTEGER PRIMARY KEY, enabled INTEGER, name TEXT, date_added INTEGER, '
             'date_modified INTEGER, description TEXT',
    "adlist": 'id INTEGER PRIMARY KEY, address TEXT, enabled INTEGER, date_added INTEGER, '
              'date_modified INTEGER, comment TEXT, date_updated INTEGER, number INTEGER, '
              'invalid_domains INTEGER, status INTEGER, abp_entries INTEGER, type INTEGER',
    "client": 'id INTEGER PRIMARY KEY, ip TEXT, date_added INTEGER, date_modified INTEGER, comment TEXT',
    "domainlist": 'id INTEGER PRIMARY KEY, type INTEGER, domain TEXT, enabled INTEGER, '
                  'date_added INTEGER, date_modified INTEGER, comment TEXT',
    "adlist_by_group": "adlist_id INTEGER, group_id INTEGER",
    "domainlist_by_group": "domainlist_id INTEGER, group_id INTEGER",
    "client_by_group": "client_id INTEGER, group_id INTEGER",
}
V5_DROP = {"abp_entries", "type"}


def gravity_db(data: dict, v6: bool) -> bytes:
    with tempfile.TemporaryDirectory(dir=ROOT / "target" if (ROOT / "target").is_dir() else None) as d:
        path = Path(d) / "gravity.db"
        db = sqlite3.connect(path)
        for table, cols in SCHEMA.items():
            if table == "adlist" and not v6:
                cols = ", ".join(c for c in cols.split(", ") if c.split()[0] not in V5_DROP)
            db.execute(f'CREATE TABLE "{table}" ({cols})')
            for row in data[table]:
                if isinstance(row, dict):
                    row = {k: v for k, v in row.items() if v6 or k not in V5_DROP or table != "adlist"}
                    db.execute(f'INSERT INTO "{table}" ({", ".join(row)}) VALUES ({", ".join("?" * len(row))})',
                               list(row.values()))
                else:
                    db.execute(f'INSERT INTO "{table}" VALUES (?, ?)', row)
        db.commit()
        db.execute("VACUUM")
        db.close()
        return path.read_bytes()


def teleporter_json(data: dict) -> dict:
    dl = data["domainlist"]
    by_type = lambda *t: [r for r in dl if r["type"] in t]
    adl = [{k: v for k, v in r.items() if k not in V5_DROP} for r in data["adlist"]]
    return {
        "whitelist.exact.json": by_type(0),
        "whitelist.regex.json": by_type(2),
        "blacklist.exact.json": by_type(1),
        "blacklist.regex.json": by_type(3),
        "adlist.json": adl,
        "domain_audit.json": [],
        "group.json": data["group"],
        "client.json": data["client"],
        "domainlist_by_group.json": [dict(domainlist_id=a, group_id=b) for a, b in data["domainlist_by_group"]],
        "adlist_by_group.json": [dict(adlist_id=a, group_id=b) for a, b in data["adlist_by_group"]],
        "client_by_group.json": [dict(client_id=a, group_id=b) for a, b in data["client_by_group"]],
    }


V5_SETUP_VARS = f"""\
PIHOLE_INTERFACE=eth0
QUERY_LOGGING=true
CACHE_SIZE=10000
DNS_FQDN_REQUIRED=true
DNS_BOGUS_PRIV=true
DNSMASQ_LISTENING=local
WEBPASSWORD={v5_password_hash()}
BLOCKING_ENABLED=true
PIHOLE_DNS_1=9.9.9.9
PIHOLE_DNS_2=1.1.1.1#5335
DNSSEC=true
REV_SERVER=true
REV_SERVER_CIDR=192.168.0.0/16
REV_SERVER_TARGET=192.168.1.1
REV_SERVER_DOMAIN=corp.lan
DHCP_ACTIVE=false
DHCP_START=192.168.77.100
DHCP_END=192.168.77.200
DHCP_ROUTER=192.168.77.1
DHCP_LEASETIME=12
PIHOLE_DOMAIN=fixture.lan
DHCP_IPv6=false
DHCP_rapid_commit=false
"""
V5_FTL_CONF = """\
PRIVACYLEVEL=0
RATE_LIMIT=500/60
BLOCKINGMODE=IP
MAXDBDAYS=30
BLOCK_IPV4=192.0.2.250
BLOCK_IPV6=2001:db8::250
"""
V5_CUSTOM_LIST = "192.0.2.10 nas.fixture.lan\n"
V5_DNSMASQ = {
    # Written from the settings above; the import skips it.
    "01-pihole.conf": "# Synthetic test file: the settings in setupVars.conf as dnsmasq options.\n"
                      "server=9.9.9.9\nserver=1.1.1.1#5335\ndomain-needed\nbogus-priv\n"
                      "rev-server=192.168.0.0/16,192.168.1.1\nserver=/corp.lan/192.168.1.1\n",
    "04-pihole-static-dhcp.conf": "dhcp-host=aa:bb:cc:dd:ee:ff,192.168.77.110,nas\n",
    "05-pihole-custom-cname.conf": "cname=media.fixture.lan,nas.fixture.lan\n",
}

V6_TOML = f"""\
# Synthetic test file: the settings of a Pi-hole v6 that the import reads.
[dns]
upstreams = ["9.9.9.9", "1.1.1.1#5335", "2620:fe::fe"]
blockTTL = 60
hosts = ["192.0.2.10 nas.fixture.lan nas", "2001:db8::10 nas.fixture.lan"]
domainNeeded = false
expandHosts = false
bogusPriv = true
dnssec = true
interface = ""
hostRecord = ""
listeningMode = "ALL"
queryLogging = true
cnameRecords = ["media.fixture.lan,nas.fixture.lan", "tv.fixture.lan,nas.fixture.lan,300"]
port = 53
revServers = ["true,192.168.0.0/16,192.168.1.1,corp.lan", "false,10.0.0.0/8,10.0.0.1#5353,off.lan"]

[dns.domain]
name = "fixture.lan"

[dns.cache]
size = 20000

[dns.blocking]
active = true
mode = "IP"

[dns.specialDomains]
mozillaCanary = true
iCloudPrivateRelay = true

[dns.reply.blocking]
force4 = true
IPv4 = "192.0.2.250"
force6 = true
IPv6 = "2001:db8::250"

[dns.rateLimit]
count = 500
interval = 60

[dhcp]
active = false
start = "192.168.77.100"
end = "192.168.77.200"
router = "192.168.77.1"
netmask = "255.255.255.0"
leaseTime = "12h"
ipv6 = false
rapidCommit = false
hosts = ["aa:bb:cc:dd:ee:ff,192.168.77.110,nas", "aa:bb:cc:dd:ee:02,192.168.77.111"]

[database]
maxDBdays = 30

[webserver]
port = "80o,443os,[::]:80o,[::]:443os"

[webserver.api]
pwhash = "{v6_password_hash()}"
totp_secret = ""
app_pwhash = ""

[misc]
dnsmasq_lines = []
"""
V6_HOSTS = "127.0.0.1\tlocalhost\n::1\t\tlocalhost\n"


def tar_gz(files: list[tuple[str, bytes]], owner: str) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as t:
        seen = set()
        for name, data in files:
            parent = ""
            for part in name.split("/")[:-1]:
                parent = f"{parent}{part}/"
                if parent not in seen:
                    seen.add(parent)
                    d = tarfile.TarInfo(parent.rstrip("/"))
                    d.type, d.mode, d.mtime = tarfile.DIRTYPE, 0o755, MTIME
                    d.uname = d.gname = owner
                    t.addfile(d)
            i = tarfile.TarInfo(name)
            i.size, i.mode, i.mtime = len(data), 0o644, MTIME
            i.uname = i.gname = owner
            t.addfile(i, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as g:
        g.write(raw.getvalue())
    return out.getvalue()


def main() -> None:
    (OUT / "v5").mkdir(parents=True, exist_ok=True)
    (OUT / "v6").mkdir(parents=True, exist_ok=True)
    text = lambda s: s.encode()
    j = lambda v: json.dumps(v, separators=(",", ":")).encode()

    v5_tele = [(n, j(v)) for n, v in teleporter_json(V5).items()]
    v5_tele += [("setupVars.conf", text(V5_SETUP_VARS)), ("dhcp.leases", b""),
                ("custom.list", text(V5_CUSTOM_LIST)), ("pihole-FTL.conf", text(V5_FTL_CONF))]
    v5_tele += [(f"dnsmasq.d/{n}", text(c)) for n, c in V5_DNSMASQ.items()]
    (OUT / "v5/teleporter.tar.gz").write_bytes(tar_gz(v5_tele, "root"))

    v5_etc = [("etc/pihole/custom.list", text(V5_CUSTOM_LIST)),
              ("etc/pihole/pihole-FTL.conf", text(V5_FTL_CONF)),
              ("etc/pihole/setupVars.conf", text(V5_SETUP_VARS)),
              ("etc/pihole/dhcp.leases", b""),
              ("etc/pihole/gravity.db", gravity_db(V5, v6=False))]
    v5_etc += [(f"etc/dnsmasq.d/{n}", text(c)) for n, c in V5_DNSMASQ.items()]
    (OUT / "v5/etc-pihole.tar.gz").write_bytes(tar_gz(v5_etc, "root"))

    with zipfile.ZipFile(OUT / "v6/teleporter.zip", "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in [("etc/pihole/pihole.toml", text(V6_TOML)), ("etc/hosts", text(V6_HOSTS)),
                           ("etc/pihole/dhcp.leases", b""),
                           ("etc/pihole/gravity.db", gravity_db(V6, v6=True))]:
            z.writestr(zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0)), data,
                       compress_type=zipfile.ZIP_DEFLATED)

    (OUT / "v5/VERSION").write_text("synthetic, shaped like a Pi-hole v5 export\n")
    (OUT / "v6/VERSION").write_text("synthetic, shaped like a Pi-hole v6 export\n")


if __name__ == "__main__":
    main()
