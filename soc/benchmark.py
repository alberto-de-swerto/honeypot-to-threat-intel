"""Paired telemetry replay through the running SIEM. Writes JSON evidence on stdout."""
import argparse
import fcntl
import json
import random
import statistics
import sys
import time
import uuid
from datetime import datetime, timezone

from soc.store import DEMO_HASH, DEMO_NETS, connect


def write(origin, rows):
    with open(f"/replay/{origin}.ndjson", "a") as out:
        for row in rows:
            out.write(json.dumps(row) + "\n")


def emit(trial, source):
    prefix = "cowrie" if source == "sensor" else "endpoint"
    auth = trial["scenario"] in {"auth_burst", "single_failure"}
    event = {"sensor": "login.failed", "endpoint": "auth.failed"} if auth else {
        "sensor": "session.file_upload", "endpoint": "file.observed"}
    n = 3 if trial["scenario"] == "auth_burst" else 1
    rows = []
    for i in range(n):
        row = dict(eventid=f"{prefix}.{event[source]}", src_ip=trial["ip"],
                   timestamp=datetime.now(timezone.utc).isoformat(), trial=trial["id"],
                   session=f"{trial['id']}-{i}")
        row.update({"username": "root", "password": "admin"} if auth else {"shasum": DEMO_HASH})
        rows.append(row)
    write(source, rows)


def run(pairs, delay, timeout):
    db = connect(readonly=True)
    run_id = uuid.uuid4().hex[:8]
    used = {r[0] for r in db.execute("SELECT DISTINCT address FROM events WHERE trial<>''")}
    pool = [str(ip) for net in DEMO_NETS[1:] for ip in net.hosts() if str(ip) not in used]
    rng = random.Random(run_id)
    rng.shuffle(pool)
    if len(pool) < pairs * 4 + 2:
        raise SystemExit("Replay address pool exhausted. Run the benchmark in a fresh Compose project.")
    trials = []
    for scenario in ("auth_burst", "file_transfer", "single_failure"):
        for i in range(1 if scenario == "single_failure" else pairs):
            for arm in ("with_sensor", "baseline"):
                trial_id = f"{run_id}-{scenario.replace('_','-')}-{i}-{arm.replace('_','-')}"
                trials.append(dict(id=trial_id, pair=i, arm=arm, scenario=scenario, ip=pool.pop()))
    rng.shuffle(trials)
    for t in trials:
        t["start"] = time.time()
        if t["arm"] == "with_sensor":
            emit(t, "sensor")
    time.sleep(delay)
    for t in trials:
        emit(t, "endpoint")
    deadline = time.monotonic() + timeout
    expected = 4 * pairs
    while time.monotonic() < deadline:
        cases = {r["trial"]: r for r in db.execute("SELECT * FROM cases WHERE trial LIKE ?", (run_id + "-%",))}
        controls_seen = db.execute("""SELECT count(*) FROM events WHERE trial LIKE ?
                                    AND origin='endpoint-replay' AND kind='failed'""",
                                   (run_id + "-single-failure-%",)).fetchone()[0] == 2
        if sum(r["responded"] is not None for r in cases.values()) >= expected and controls_seen:
            # Give late baseline alerts and negative controls a logcollector cycle.
            time.sleep(3)
            break
        time.sleep(0.25)
    cases = {r["trial"]: r for r in db.execute("SELECT * FROM cases WHERE trial LIKE ?", (run_id + "-%",))}
    for t in trials:
        r = cases.get(t["id"])
        t.update(detected=r["detected"] if r else None, responded=r["responded"] if r else None,
                 origin=r["origin"] if r else None, rule=r["rule"] if r else None,
                 decision=r["decision"] if r else None)
    summary = {}
    for arm in ("baseline", "with_sensor"):
        group = [t for t in trials if t["arm"] == arm and t["scenario"] != "single_failure"]
        def mean(a, b):
            values = [t[a] - t[b] for t in group if t[a] is not None and t[b] is not None]
            return round(statistics.mean(values), 3) if values else None
        summary[arm] = dict(expected=len(group), detected=sum(t["detected"] is not None for t in group),
                            verified=sum(t["responded"] is not None for t in group),
                            mttd_s=mean("detected", "start"), mttr_s=mean("responded", "detected"),
                            start_to_response_s=mean("responded", "start"))
    control_events = db.execute("SELECT count(*) FROM events WHERE trial LIKE ? AND origin='endpoint-replay'",
                                (run_id + "-single-failure-%",)).fetchone()[0]
    false_alerts = sum(t["detected"] is not None for t in trials if t["scenario"] == "single_failure")
    result = dict(run=run_id, dataset="synthetic paired replay", endpoint_delay_s=delay,
                  summary=summary, control_endpoint_events=control_events, control_alerts=false_alerts, trials=trials)
    print(json.dumps(result, indent=2))
    return control_events == 2 and false_alerts == 0 and all(
        s["expected"] == s["verified"] for s in summary.values())


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--pairs", type=int, default=3, choices=range(1, 21), metavar="1..20")
    p.add_argument("--delay", type=float, default=8)
    p.add_argument("--timeout", type=float, default=60)
    args = p.parse_args()
    if args.delay < 0 or args.timeout <= 0:
        p.error("delay must be nonnegative and timeout positive")
    with open("/replay/benchmark.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        sys.exit(0 if run(args.pairs, args.delay, args.timeout) else 1)
