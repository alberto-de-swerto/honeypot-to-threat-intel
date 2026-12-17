"""Count verified local sensor coverage toward one bounded 72-hour observation."""
import json
from pathlib import Path

TARGET = 72 * 3600


def record(db, stamp):
    old = db.execute("SELECT value FROM settings WHERE key='coverage'").fetchone()
    coverage = json.loads(old[0]) if old else dict(first=stamp, last=stamp, seconds=0, gaps=0)
    delta = stamp - coverage["last"]
    if delta < 0 or coverage["seconds"] >= TARGET or (old and delta == 0):
        return
    if delta <= 90:
        coverage["seconds"] += delta
    else:
        coverage["gaps"] += 1
    coverage["last"] = stamp
    with db:
        db.execute("REPLACE INTO settings VALUES ('coverage',?)", (json.dumps(coverage),))


def report(db):
    row = db.execute("SELECT value FROM settings WHERE key='coverage'").fetchone()
    if not row:
        return dict(status="awaiting heartbeat", target_hours=72)
    c = json.loads(row[0])
    counts = dict(db.execute("""SELECT kind,count(*) FROM events WHERE origin='cowrie'
                             AND ts BETWEEN ? AND ? GROUP BY kind""", (c["first"], c["last"])))
    return dict(status="complete" if c["seconds"] >= TARGET else "collecting", target_hours=72,
                verified_seconds=round(c["seconds"],1), first_utc_epoch=c["first"],
                last_utc_epoch=c["last"], gaps_over_90s=c["gaps"], live_event_counts=counts)


def sample(db):
    try:
        stamp = float(Path("/sensor/run/lab-heartbeat").read_text())
    except (OSError, ValueError):
        return
    record(db, stamp)
