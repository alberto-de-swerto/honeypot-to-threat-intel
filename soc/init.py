from pathlib import Path

from soc.store import connect

if __name__ == "__main__":
    for name in ("/feed/events.ndjson", "/replay/sensor.ndjson", "/replay/endpoint.ndjson"):
        Path(name).touch(exist_ok=True)
    connect().close()
