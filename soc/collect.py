"""Sanitize Cowrie JSONL before any telemetry reaches the SIEM or dashboard."""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import time
from datetime import datetime

from soc.observation import sample
from soc.store import connect, is_demo, queue_intel

INPUTS = {"/sensor/log/cowrie/cowrie.json": "cowrie", "/replay/sensor.ndjson": "sensor-replay",
          "/replay/endpoint.ndjson": "endpoint-replay"}
KINDS = {"cowrie.session.connect": "connection", "cowrie.login.failed": "failed",
         "cowrie.login.success": "login", "cowrie.session.file_download": "file",
         "cowrie.session.file_upload": "file", "endpoint.auth.failed": "failed",
         "endpoint.file.observed": "file"}


def protect(value, public, key):
    if value in public:
        return value
    return "#" + hmac.new(key, value.encode(), hashlib.sha256).hexdigest()[:12]


def ingest(db, row, origin, key):
    if not isinstance(row, dict):
        return
    event = row.get("eventid")
    if not isinstance(event, str) or event not in KINDS:
        return
    if event.startswith("endpoint.") != (origin == "endpoint-replay"):
        return
    mode = "live" if origin == "cowrie" else "replay"
    try:
        addr = ipaddress.ip_address(row["src_ip"])
        stamp = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            return
        ts = stamp.timestamp()
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
        return
    trial = str(row.get("trial", "")) if mode == "replay" else ""
    if mode == "replay" and (not is_demo(addr) or not re.fullmatch(r"[a-z0-9-]{1,80}", trial)):
        return
    address = str(addr)
    kind = KINDS[event]
    digest = str(row.get("shasum", "")).lower() if kind == "file" else ""
    if kind == "file" and not re.fullmatch(r"[0-9a-f]{64}", digest):
        return
    credential = ""
    if kind in {"failed", "login"}:
        user = protect(str(row.get("username", "")), {"root", "admin", "guest"}, key)
        pwd = protect(str(row.get("password", "")), {"admin", "123456", "guest"}, key)
        credential = f"{user} / {pwd}" if "password" in row else f"{user} / (key)"
    session = str(row.get("session", ""))[:100]
    uid = hashlib.sha256((origin + json.dumps(row, sort_keys=True)).encode()).hexdigest()
    added = db.execute("INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?,?)",
                       (uid, ts, origin, trial, address, session, kind, credential, digest)).rowcount
    if not added:
        return
    if addr.is_global or mode == "replay":
        queue_intel(db, address, mode)
    queue_intel(db, digest, mode)
    signal = kind
    if kind == "failed":
        count = db.execute("""SELECT count(*) FROM events WHERE origin=? AND trial=? AND
                           address=? AND kind='failed' AND ts BETWEEN ? AND ?""",
                           (origin, trial, address, ts - 60, ts)).fetchone()[0]
        if count >= 3:
            signal = "auth_burst"
    if kind == "file":
        signal = "file_transfer"
    data = dict(pipeline="honey-intel", signal=signal, address=address, uid=uid, origin=origin)
    db.execute("INSERT INTO outbox VALUES (?,?)", (uid, json.dumps(data)))


def consume(db, path, origin, key):
    try:
        stream = open(path, "rb")
    except FileNotFoundError:
        return
    with stream:
        stat = os.fstat(stream.fileno())
        old = db.execute("SELECT inode,offset FROM cursors WHERE name=?", (path,)).fetchone()
        if old and old[0] == stat.st_ino and old[1] <= stat.st_size:
            stream.seek(old[1])
        start = stream.tell()
        with db:
            for _ in range(500):
                offset = stream.tell()
                line = stream.readline()
                if not line.endswith(b"\n"):
                    stream.seek(offset)
                    break
                try:
                    data = json.loads(line)
                except (ValueError, UnicodeDecodeError):
                    continue
                ingest(db, data, origin, key)
            if stream.tell() != start:
                db.execute("REPLACE INTO cursors VALUES (?,?,?)", (path, stat.st_ino, stream.tell()))


def flush(db):
    batch = db.execute("SELECT * FROM outbox ORDER BY rowid LIMIT 1000").fetchall()
    if batch:
        with open("/feed/events.ndjson", "a") as out:
            out.writelines(r["line"] + "\n" for r in batch)
            out.flush()
            os.fsync(out.fileno())
        with db:
            db.executemany("DELETE FROM outbox WHERE uid=?", [(r["uid"],) for r in batch])


def main():
    db = connect()
    with db:
        db.execute("INSERT OR IGNORE INTO settings VALUES ('credential-key',?)", (secrets.token_hex(32),))
    key = bytes.fromhex(db.execute("SELECT value FROM settings WHERE key='credential-key'").fetchone()[0])
    while True:
        for path, origin in INPUTS.items():
            consume(db, path, origin, key)
        flush(db)
        sample(db)
        time.sleep(0.25)


if __name__ == "__main__":
    main()
