import io
import ipaddress
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from soc import collect, enrich, observation, response, store


class Pipeline(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        loc = patch.object(store, "DB", str(Path(self.temp.name, "db")))
        loc.start()
        self.addCleanup(loc.stop)
        self.db = store.connect()
        self.addCleanup(self.db.close)
        self.row = dict(timestamp="2026-01-03T08:13:00Z", eventid="cowrie.login.failed",
                        src_ip="192.0.2.31", username="unknown", password="unit-secret", trial="r1", session="s")
        self.add = lambda row: collect.ingest(self.db, row, "sensor-replay", b"key")

    def test_duplicates_window_and_credential_privacy(self):
        for sec in (0, 0, 1, 2):
            self.add(dict(self.row, timestamp=f"2026-01-03T08:13:0{sec}Z"))
        signals = [json.loads(r[0])["signal"] for r in self.db.execute("SELECT line FROM outbox ORDER BY rowid")]
        self.assertEqual(signals, ["failed", "failed", "auth_burst"])
        self.assertNotIn("unit-secret", str([tuple(r) for r in self.db.execute("SELECT * FROM events")]))
        self.add(dict(self.row, timestamp="2026-01-03T08:14:03Z"))
        self.assertEqual(json.loads(self.db.execute("SELECT line FROM outbox ORDER BY rowid DESC").fetchone()[0])["signal"],"failed")

    def test_digest_and_provenance(self):
        for change in (dict(src_ip="8.8.8.8"),dict(eventid="endpoint.auth.failed"),
                       dict(eventid="cowrie.session.file_upload",shasum="broken")):
            self.add(dict(self.row, **change))
        self.assertEqual(self.db.execute("SELECT count(*) FROM events").fetchone()[0],0)
        self.add(dict(self.row, eventid="cowrie.session.file_upload", shasum=store.DEMO_HASH))
        self.assertEqual(self.db.execute("SELECT family FROM intel WHERE indicator=?", (store.DEMO_HASH,)).fetchone()[0], "Training.Sample")

    def test_partial_line_and_rotated_current_file(self):
        path = str(Path(self.temp.name, "log"))
        Path(path).write_text(json.dumps(self.row))
        collect.consume(self.db, path, "sensor-replay", b"k")
        with open(path,"a") as out:
            out.write("\n")
        collect.consume(self.db,path,"sensor-replay",b"k")
        os.rename(path,path + ".old")
        Path(path).write_text(json.dumps(dict(self.row, session="other")) + "\n")
        collect.consume(self.db,path,"sensor-replay",b"k")
        self.assertEqual(self.db.execute("SELECT count(*) FROM events").fetchone()[0],2)

    def test_case_dedup_and_default_owner(self):
        self.add(self.row)
        uid = self.db.execute("SELECT uid FROM events").fetchone()[0]
        alert = dict(rule={"id":"100111"}, data={"uid":uid},timestamp="2026-01-03T08:13:01+00:00")
        for _ in range(2):
            response.register(self.db, alert)
        self.assertEqual(self.db.execute("SELECT count(*) FROM cases").fetchone()[0],1)
        self.assertEqual(self.db.execute("SELECT analyst FROM cases").fetchone()[0],"Albert Khechoyan")

    def test_firewall_policy(self):
        row = dict(address="192.0.2.31", rule="100112",origin="cowrie")
        self.assertEqual(response.decision(row,[],10),"non-public source")
        row["origin"]="sensor-replay"
        self.assertEqual(response.decision(row,[],1),"awaiting hash corroboration")
        self.assertEqual(response.decision(row,[],2),"contain")
        self.assertEqual(response.decision(row,[ipaddress.ip_network("192.0.2.0/24")],5),"allowlisted")

    def test_observation_pauses_and_freezes(self):
        for stamp in (1000, 1030, 1030, 1020, 1400, 1430):
            observation.record(self.db, stamp)
        result = observation.report(self.db)
        self.assertEqual(result["gaps_over_90s"], 1)
        self.assertEqual(result["verified_seconds"], 60)
        with patch.object(observation, "TARGET", 60):
            observation.record(self.db, 1460)
            self.assertEqual(observation.report(self.db)["last_utc_epoch"], 1430)
            self.assertEqual(observation.report(self.db)["status"], "complete")

    def test_vt_lookup_contract(self):
        payload = {"data":{"attributes":{"last_analysis_stats":{"malicious":3},
                   "popular_threat_classification":{"popular_threat_name":[{"value":"sample"}]}}}}
        with patch("urllib.request.urlopen", return_value=io.BytesIO(json.dumps(payload).encode())) as get:
            self.assertEqual(enrich.lookup(store.DEMO_HASH,"test"), ("","sample",3,"ok",86400))
            self.assertEqual(get.call_args.args[0].full_url, "https://www.virustotal.com/api/v3/files/" + store.DEMO_HASH)


if __name__ == "__main__":
    unittest.main()
