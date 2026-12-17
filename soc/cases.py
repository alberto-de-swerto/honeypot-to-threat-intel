"""Analyst CLI, accessible through docker compose exec response."""
import argparse
from soc.store import connect

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("id")
    p.add_argument("--assign", required=True)
    p.add_argument("--status", choices=["open", "reviewed", "closed"], required=True)
    a = p.parse_args()
    db = connect()
    with db:
        changed = db.execute("UPDATE cases SET analyst=?,status=? WHERE id=?",
                             (a.assign, a.status, a.id)).rowcount
    if not changed:
        p.error("unknown case ID")
    print(f"{a.id}  {a.status}  {a.assign}")
