import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from artex_antidote import correlate as module
from artex_antidote.appaudit import AppAuditLedger
from artex_antidote.dashboard import render_dashboard


NOW = datetime(2026, 12, 17, 16, 5, tzinfo=timezone.utc)
LOGIN = dict(kind="auth.sign_in", ts="2026-12-17T16:00:00.000Z", ip="203.0.113.42",
             actor={"user_id": "person", "role": "owner"})
GRANT = dict(kind="auth.role_change", ts="2026-12-17T16:01:30.000Z",
             ip=LOGIN["ip"], target={"role_after": "admin"})


class TimelineTests(unittest.TestCase):
    def test_window_and_owner_safety(self):
        result = module.correlate(app=[GRANT, LOGIN], now=NOW)
        incident, = result["incidents"]
        self.assertEqual(incident["severity"], "critical")
        self.assertEqual(incident["recommended_action"], "alert_owner")
        self.assertEqual([e["event"] for e in incident["events"]], ["sign_in", "privilege_grant"])
        self.assertEqual(module.correlate(app=[LOGIN, GRANT], window_seconds=89)["incidents"], [])
        html = render_dashboard({"correlation": result})
        self.assertIn("privilege_grant", html)
        self.assertNotIn("ALL CLEAR", html)

    def test_missing_and_quiet(self):
        edge = dict(timestamp_utc=LOGIN["ts"], attributed_ip=LOGIN["ip"], method="GET", path="/")
        self.assertEqual(module.correlate(edge=[edge])["missing_sources"], ["idp", "edr"])
        self.assertFalse(module.correlate(edge=[edge], app=[LOGIN])["incidents"])

    def test_cross_layer_and_secrets(self):
        edge = dict(timestamp_utc=LOGIN["ts"], attributed_ip=LOGIN["ip"], severity="high")
        idp = dict(ts=GRANT["ts"], actor="person", email="user@example.test",
                   password="sensitive", authorization="Bearer sensitive")
        edr = dict(ts="2026-12-17T17:02:00+01:00", email="user@example.test")
        with patch.object(module, "sanitize_record", wraps=module.sanitize_record) as sanitize:
            result = module.correlate(edge=[edge], app=[LOGIN], idp=[idp], edr=[edr], now=NOW)
            sanitize.assert_any_call(idp)
            sanitize.assert_any_call(edr)
        self.assertEqual(result["missing_sources"], [])
        self.assertEqual(len(result["incidents"][0]["events"]), 4)
        for forbidden in ("sensitive", "Bearer", "@example", "password"):
            self.assertNotIn(forbidden, json.dumps(result))
        self.assertEqual(module.correlate(idp=[idp], now=NOW, stale_seconds=60)["missing_sources"],
                         ["idp", "edr"])

    def test_file_formats_and_broken_chain(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            ledger = path / "app"
            AppAuditLedger(str(ledger)).append(LOGIN)
            (path / "idp").write_text(json.dumps([dict(ts=LOGIN["ts"], ip=LOGIN["ip"])]))
            (path / "edr").write_text(json.dumps(dict(ts=GRANT["ts"], ip=LOGIN["ip"])))
            args = SimpleNamespace(evidence=None, app_ledger=str(ledger), idp=path / "idp",
                                   edr=path / "edr", window_seconds=300, stale_seconds=86400)
            self.assertEqual(len(module.report(args)["incidents"][0]["events"]), 3)
            ledger.write_text(ledger.read_text().replace("person", "edited"))
            with self.assertRaises(ValueError):
                module.report(args)
