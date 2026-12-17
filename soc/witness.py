"""Check the service from the same authorized lab client before and after containment."""
import json
import socket
import time
import urllib.request
import uuid

from soc.benchmark import emit
from soc.store import connect


def fetch():
    with urllib.request.urlopen("http://protected:8080/", timeout=2) as reply:
        assert reply.read().strip() == b"Protected lab service"
        return reply.status


def main():
    before = fetch()
    with socket.create_connection(("protected", 8080), timeout=2) as client:
        address = client.getsockname()[0]
    assert address == "192.0.2.10", "run with docker compose --profile tools up witness"
    trial = dict(id="witness-" + uuid.uuid4().hex[:8], ip=address, scenario="auth_burst")
    emit(trial, "sensor")
    db = connect(readonly=True)
    for _ in range(120):
        r = db.execute("SELECT id,decision FROM cases WHERE trial=? AND responded IS NOT NULL",
                       (trial["id"],)).fetchone()
        if r:
            break
        time.sleep(0.5)
    else:
        raise RuntimeError("no verified containment within 60 seconds")
    try:
        fetch()
    except OSError as err:
        if not isinstance(getattr(err, "reason", err), TimeoutError):
            raise
        print(json.dumps(dict(client=address, before_http=before, after_http="connection timed out",
                              case=r["id"], decision=r["decision"]), indent=2))
        return
    raise RuntimeError("contained client can still reach protected service")


if __name__ == "__main__":
    main()
