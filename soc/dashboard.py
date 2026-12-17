"""Loopback-only read view. All sensor-controlled values are escaped."""
import html
import json
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from soc.observation import report
from soc.store import connect

TEMPLATE = Path(__file__).with_name("dashboard.html").read_text()


def esc(value):
    return html.escape(str(value), quote=True)


def utc(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%H:%M:%S") if ts else "—"


def rank(title, unit, rows):
    items = "".join(f'<li><span>{esc(r[0])}</span><b>{r[1]}</b>'
                    f'<i style="width:{100*r[1]/rows[0][1]:.1f}%"></i></li>' for r in rows)
    return f'<article><h2>{title}</h2><small>{unit}</small><ol>{items}</ol></article>' if items else (
        f'<article><h2>{title}</h2><small>{unit}</small><p class="empty">No observations yet</p></article>')


def render(db, mode, case):
    pred = "origin='cowrie'" if mode == "live" else "origin IN ('sensor-replay','endpoint-replay')"
    events = db.execute(f"SELECT count(*),count(DISTINCT address) FROM events WHERE {pred}").fetchone()
    count, verified = db.execute(f"SELECT count(*),count(responded) FROM cases WHERE {pred}").fetchone()
    cards = "".join(f'<div><small>{name}</small><strong>{num}</strong></div>' for name,num in
                    zip(("Events", "Source IPs", "Cases", "Verified responses"), (*events, count, verified)))
    ranking = rank("Countries", "Distinct source IPs", db.execute(f"""
        SELECT coalesce(nullif(i.country,''),'Unknown'),count(DISTINCT e.address) AS n
        FROM events e LEFT JOIN intel i ON i.indicator=e.address AND i.mode=?
        WHERE {pred} GROUP BY 1 ORDER BY n DESC,1 LIMIT 4""", (mode,)).fetchall())
    ranking += rank("Credentials", "Observed login events", db.execute(f"""
        SELECT credential,count(*) AS n FROM events WHERE {pred} AND credential<>''
        GROUP BY 1 ORDER BY n DESC,1 LIMIT 4""").fetchall())
    ranking += rank("File families", "Distinct observed hashes", db.execute(f"""
        SELECT coalesce(nullif(i.family,''),'Unknown'),count(DISTINCT e.digest) AS n
        FROM events e LEFT JOIN intel i ON i.indicator=e.digest AND i.mode=?
        WHERE {pred} AND e.digest<>'' GROUP BY 1 ORDER BY n DESC,1 LIMIT 4""", (mode,)).fetchall())
    rows = db.execute(f"SELECT * FROM cases WHERE {pred} ORDER BY detected DESC,id LIMIT 60").fetchall()
    table = "".join(f'''<tr><td><a href="?mode={mode}&amp;case={r['id']}#detail">{esc(r['id'][:8])}</a></td>
        <td>{'Authentication burst' if r['rule']=='100111' else 'File transfer'}</td>
        <td>{esc(r['address'])}</td><td>{esc(r['analyst'])}</td><td>{esc(r['status'])}</td>
        <td>{esc(r['decision'])}</td><td>{utc(r['detected'])}</td></tr>''' for r in rows)
    selected = db.execute(f"SELECT * FROM cases WHERE {pred} AND id=?", (case,)).fetchone()
    detail = ""
    if selected:
        r = selected
        fields = {"Case":r["id"], "Telemetry":r["origin"], "Wazuh rule":r["rule"],
                  "First detection (UTC)":utc(r["detected"]), "Kernel confirmation (UTC)":utc(r["responded"]),
                  "SHA-256":r["digest"] or "—", "Evidence UID":r["uid"], "Trial":r["trial"] or "—"}
        detail = '<article id="detail"><h2>Case evidence</h2><dl>' + "".join(
            f'<dt>{k}</dt><dd>{esc(v)}</dd>' for k,v in fields.items()) + '</dl></article>'
    notice = ("Synthetic telemetry · fixture country and family labels" if mode == "replay" else
              "Local Cowrie telemetry · country and family labels require VirusTotal results")
    page = TEMPLATE
    for key, value in {"MODE":mode,"NOTICE":notice,"TIME":utc(time.time()),"CARDS":cards,"RANK":ranking,
                       "ROWS":table or '<tr><td colspan="7">No incidents in this view.</td></tr>',
                       "DETAIL":detail}.items():
        page = page.replace("{{"+key+"}}", value)
    return page


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        if url.path not in {"/", "/observation.json"}:
            self.send_error(404)
            return
        params = parse_qs(url.query)
        mode = "live" if params.get("mode") == ["live"] else "replay"
        db = connect(readonly=True)
        try:
            page = (json.dumps(report(db), indent=2) if url.path == "/observation.json" else
                    render(db, mode, params.get("case", [""])[0])).encode()
        finally:
            db.close()
        self.send_response(200)
        self.send_header("Content-Type", "application/json" if url.path.endswith(".json") else "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8787), Handler).serve_forever()
