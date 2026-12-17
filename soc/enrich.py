"""Quota-paced read-only VT v3 lookups. Queue and retry times survive restarts."""
import json
import os
import time
import urllib.error
import urllib.request

from soc.store import connect


def lookup(indicator, key):
    resource = "ip_addresses" if len(indicator) != 64 else "files"
    req = urllib.request.Request(f"https://www.virustotal.com/api/v3/{resource}/{indicator}",
                                 headers={"x-apikey": key})
    with urllib.request.urlopen(req, timeout=10) as response:
        attr = json.load(response)["data"]["attributes"]
    names = attr.get("popular_threat_classification", {}).get("popular_threat_name", [])
    family = names[0]["value"] if names else ""
    return (attr.get("country", ""), family, attr.get("last_analysis_stats", {}).get("malicious"), "ok", 86400)


def main():
    db = connect()
    key = os.getenv("VT_API_KEY")
    while True:
        row = db.execute("""SELECT indicator FROM intel WHERE mode='live' AND next_lookup<=?
                            ORDER BY next_lookup,rowid LIMIT 1""", (time.time(),)).fetchone()
        if not key or not row:
            time.sleep(2)
            continue
        try:
            values = lookup(row[0], key)
        except urllib.error.HTTPError as err:
            delay = 86400 if err.code in (401, 403, 404) else 300
            values = ("", "", None, f"http-{err.code}", delay)
        except (OSError, ValueError, KeyError):
            values = ("", "", None, "retry", 60)
        country, family, malicious, status, delay = values
        with db:
            db.execute("""UPDATE intel SET country=?,family=?,malicious=?,status=?,next_lookup=?
                          WHERE indicator=? AND mode='live'""",
                       (country, family, malicious, status, time.time() + delay, row[0]))
        time.sleep(max(16, 300 if status == "http-429" else 0))


if __name__ == "__main__":
    main()
