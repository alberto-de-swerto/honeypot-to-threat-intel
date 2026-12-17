"""Consume Wazuh Active Response messages and reconcile the service's timed sets."""
import hashlib
import ipaddress
import json
import os
import subprocess
import time
from datetime import datetime
from pathlib import Path

from soc.store import RULES, connect, is_demo

TTL = 600


def nft(*args, check=True):
    return subprocess.run(["nft", *args], check=check, capture_output=True, text=True)


def initialize():
    if nft("list", "table", "inet", "honey", check=False).returncode:
        rules = """table inet honey {
          set contained4 { type ipv4_addr; flags timeout; timeout 10m; }
          set contained6 { type ipv6_addr; flags timeout; timeout 10m; }
          chain input {
            type filter hook input priority 0; policy accept;
            tcp dport 8080 ip saddr @contained4 counter drop
            tcp dport 8080 ip6 saddr @contained6 counter drop
          }
        }"""
        subprocess.run(["nft", "-f", "-"], input=rules, text=True, check=True)


def apply(address, seconds):
    addr = ipaddress.ip_address(address)
    target = f"contained{addr.version}"
    key = f"element inet honey {target} {{ {addr} }}"
    exists = nft("get", *key.split(), check=False).returncode == 0
    rules = (f"delete {key}\n" if exists else "")
    rules += f"add element inet honey {target} {{ {addr} timeout {seconds}s }}\n"
    subprocess.run(["nft", "-f", "-"], input=rules, text=True, check=True)
    nft("get", "element", "inet", "honey", target, "{", str(addr), "}")


def decision(row, allow, positives):
    addr = ipaddress.ip_address(row["address"])
    if any(addr in net for net in allow):
        return "allowlisted"
    if row["origin"] == "cowrie" and (not addr.is_global or addr.is_multicast):
        return "non-public source"
    if row["origin"] != "cowrie" and not is_demo(addr):
        return "invalid fixture source"
    if row["rule"] == "100112" and (positives or 0) < 2:
        return "awaiting hash corroboration"
    return "contain"


def register(db, alert):
    rule = str(alert["rule"]["id"])
    if rule not in RULES:
        return
    event = db.execute("SELECT * FROM events WHERE uid=?", (alert["data"]["uid"],)).fetchone()
    if not event:
        return
    # Merge repeated signals within one replay trial or one 10-minute live window.
    group = event["trial"] or str(int(event["ts"]) // TTL)
    identity = f"{group}/{event['address']}/{rule}"
    if event["digest"] and not event["trial"]:
        identity += "/" + event["digest"]
    # Preserve pre-existing case IDs when upgrading an existing deployment.
    known = db.execute("SELECT id FROM cases WHERE uid=? AND rule=?", (event["uid"], rule)).fetchone()
    key = known[0] if known else hashlib.sha256(identity.encode()).hexdigest()[:16]
    detected = datetime.fromisoformat(alert["timestamp"]).timestamp()
    analyst = "Albert Khechoyan" if rule == "100111" else "Kamil Gizzatullin"
    db.execute("INSERT OR IGNORE INTO cases VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
               (key, event["uid"], rule, event["address"], event["digest"], event["origin"],
                event["trial"], analyst, "open", "queued", detected, None))


def process(db, allow):
    for path in Path("/dispatch").glob("*.json"):
        with db:
            register(db, json.loads(path.read_bytes()))
        path.unlink()
    rows = db.execute("""SELECT c.*, i.malicious, e.ts FROM cases c JOIN events e ON e.uid=c.uid LEFT JOIN intel i ON
                       i.indicator=c.digest AND i.mode=CASE WHEN c.origin='cowrie' THEN 'live'
                       ELSE 'replay' END WHERE c.responded IS NULL AND c.status='open'""").fetchall()
    for r in rows:
        result = decision(r, allow, r["malicious"])
        responded = None
        if time.time() - min(r["detected"], r["ts"]) >= TTL:
            result = "expired signal"
        if result == "contain":
            apply(r["address"], TTL)
            responded = time.time()
            result = "nft verified"
        if result != r["decision"]:
            with db:
                db.execute("UPDATE cases SET decision=?,responded=? WHERE id=?", (result, responded, r["id"]))


def main():
    db = connect()
    allow = [ipaddress.ip_network(s.strip()) for s in os.getenv("ALLOW_CIDRS", "").split(",") if s.strip()]
    initialize()
    for row in db.execute("SELECT address,responded FROM cases WHERE responded>?", (time.time() - TTL,)):
        if not any(ipaddress.ip_address(row[0]) in net for net in allow):
            apply(row[0], max(1, int(row[1] + TTL - time.time())))
    while True:
        process(db, allow)
        time.sleep(0.25)


if __name__ == "__main__":
    main()
