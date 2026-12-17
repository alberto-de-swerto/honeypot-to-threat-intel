"""Inject one blinded telemetry card and print a receipt to the facilitator."""
import argparse
import json
import random
import time
import uuid
from soc.benchmark import emit
from soc.store import DEMO_NETS, connect

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--card", choices=["auth_burst", "file_transfer", "single_failure", "random"], default="random")
    args = p.parse_args()
    rng = random.SystemRandom()
    card = rng.choice(["auth_burst", "file_transfer", "single_failure"]) if args.card == "random" else args.card
    db = connect(readonly=True)
    used = {r[0] for r in db.execute("SELECT DISTINCT address FROM events")}
    choices = [str(ip) for net in DEMO_NETS[1:] for ip in net.hosts() if str(ip) not in used]
    trial = dict(id=uuid.uuid4().hex[:12], scenario=card, ip=rng.choice(choices), start=time.time())
    emit(trial, "sensor")
    print(json.dumps(trial))
