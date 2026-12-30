import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from artex_antidote import cli
from artex_antidote.appaudit import AppAuditLedger


class WitnessTests(unittest.TestCase):
    def test_idle_deleted_and_rewritten(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "local"
            writer = AppAuditLedger(str(Path(folder) / "source"))
            rows = [writer.append({"kind": "auth.sign_in"}) for _ in range(3)]
            args = ["root-justice", "app-audit", "mirror", "--ledger", str(path),
                    "--url", "https://example.test/audit", "--token-env", "TEST_RJ"]
            def check(batch, expected, cursor):
                out = io.StringIO()
                status = 0
                with patch.dict(os.environ, {"TEST_RJ": "synthetic"}), patch("sys.argv", args), \
                        patch("artex_antidote.appwitness._http_get_json",
                              return_value={"entries": batch, "has_more": False}) as fetch, redirect_stdout(out):
                    try:
                        cli.main()
                    except SystemExit as exc:
                        status = exc.code
                self.assertIn(f"after_seq={cursor}&", fetch.call_args.args[0])
                self.assertEqual(status, expected)
                return json.loads(out.getvalue())

            check([], 0, 0)
            check(rows[:2], 0, 0)
            check(rows[1:2], 0, 1)
            before = path.read_bytes()
            for batch in ([], rows[2:]):
                alert = check(batch, 1, 1)["alerts"][0]
                self.assertEqual((alert["kind"], alert["severity"]), ("tamper_missing_anchor", "critical"))
            self.assertEqual(check([dict(rows[1], entry_hash="bad")], 1, 1)["alerts"][0]["kind"], "tamper_edited")
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(check(rows[1:], 0, 1)["mirror"]["accepted"], 1)
