"""Small shared incident store. All timestamps are UTC Unix seconds."""
import hashlib
import ipaddress
import os
import sqlite3

DB = os.getenv("SOC_DB", "/state/lab.sqlite")
DEMO_NETS = tuple(map(ipaddress.ip_network, ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")))
DEMO_HASH = hashlib.sha256(b"Harmless network security course fixture\n").hexdigest()
RULES = {"100111": "auth_burst", "100112": "file_transfer"}


def connect(readonly=False):
    uri = f"file:{DB}?mode=ro" if readonly else DB
    db = sqlite3.connect(uri, uri=readonly, timeout=15)
    db.row_factory = sqlite3.Row
    if not readonly:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript("""
        CREATE TABLE IF NOT EXISTS events (
          uid TEXT PRIMARY KEY, ts REAL, origin TEXT, trial TEXT, address TEXT,
          session TEXT, kind TEXT, credential TEXT, digest TEXT);
        CREATE INDEX IF NOT EXISTS correlation ON events(origin,trial,address,kind,ts);
        CREATE TABLE IF NOT EXISTS outbox (uid TEXT PRIMARY KEY, line TEXT);
        CREATE TABLE IF NOT EXISTS cursors (name TEXT PRIMARY KEY, inode INTEGER, offset INTEGER);
        CREATE TABLE IF NOT EXISTS intel (
          indicator TEXT, mode TEXT, provider TEXT, country TEXT, family TEXT,
          malicious INTEGER, status TEXT, next_lookup REAL, PRIMARY KEY(indicator,mode));
        CREATE TABLE IF NOT EXISTS cases (
          id TEXT PRIMARY KEY, uid TEXT, rule TEXT, address TEXT, digest TEXT, origin TEXT,
          trial TEXT, analyst TEXT, status TEXT, decision TEXT, detected REAL, responded REAL);
        CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
        """)
    return db


def is_demo(address):
    return any(address in net for net in DEMO_NETS)


def queue_intel(db, indicator, mode):
    if not indicator:
        return
    if mode == "replay":
        is_hash = indicator == DEMO_HASH
        country = {"192": "NZ", "198": "FI", "203": "BR"}.get(indicator.split(".")[0], "")
        record = ("fixture", country, "Training.Sample" if is_hash else "", 4 if is_hash else 0, "fixture", 0)
    else:
        record = ("VirusTotal", "", "", None, "pending", 0)
    db.execute("INSERT OR IGNORE INTO intel VALUES (?,?,?,?,?,?,?,?)", (indicator, mode, *record))
