"""Acceptance tests for the read-only 'root-justice brief' CLI narrator."""

from __future__ import annotations

import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from artex_antidote.brief import render_plain_brief, run_brief
from artex_antidote.evidence import EvidenceRecord, EvidenceStore


def _make_record(ip: str, path: str, severity: str, reasons: list[str], *, reportable: bool = True) -> EvidenceRecord:
    return EvidenceRecord(
        timestamp_utc="2026-12-20T12:00:00.000Z",
        stream_id="s-1",
        attributed_ip=ip,
        attributed_confidence="high",
        is_reportable=reportable,
        ip_chain=[{"ip": ip, "source": "socket"}],
        method="GET",
        path=path,
        user_agent="synthetic-scanner/1.0",
        header_hash="0" * 64,
        body_sha256="0" * 64,
        severity=severity,
        reasons=reasons,
        matched_rule="synthetic-rule",
        action_taken="blocked" if severity != "none" else "allowed",
    )


class TestCliBrief(unittest.TestCase):
    def test_plain_output_summarizes_synthetic_events_without_ansi(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Path(tmp) / "evidence.jsonl"
            store = EvidenceStore(str(ledger))
            store.append(_make_record("203.0.113.42", "/wp-login.php", "high", ["wordpress_canary"]))
            store.append(_make_record("198.51.100.19", "/.env", "medium", ["secret_probe"], reportable=False))

            proc = subprocess.run(
                [sys.executable, "-m", "artex_antidote.cli", "brief", "--evidence", str(ledger), "--plain"],
                capture_output=True,
                text=True,
                check=True,
            )
            out = proc.stdout
            self.assertNotIn("\x1b", out)
            self.assertIn("Root Justice Incident Briefing (Read-Only)", out)
            self.assertIn("Defense Squad:", out)
            self.assertIn("203.0.113.42", out)
            self.assertIn("198.51.100.19", out)
            self.assertIn("Event 1 of 2", out)
            self.assertIn("Event 2 of 2", out)

    def test_benign_ledger_outputs_all_clear(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Path(tmp) / "evidence.jsonl"
            store = EvidenceStore(str(ledger))
            store.append(_make_record("203.0.113.42", "/health", "none", [], reportable=False))

            out = render_plain_brief(str(ledger))
            self.assertNotIn("\x1b", out)
            self.assertIn("ALL CLEAR", out)
            self.assertIn("All recorded activity was benign", out)

    def test_missing_or_empty_ledger_reports_clearly_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist.jsonl"
            out_missing = render_plain_brief(str(missing))
            self.assertNotIn("\x1b", out_missing)
            self.assertIn("No evidence ledger found", out_missing)
            self.assertNotIn("ALL CLEAR", out_missing)

            empty = Path(tmp) / "empty.jsonl"
            empty.write_text("", encoding="utf-8")
            out_empty = render_plain_brief(str(empty))
            self.assertNotIn("\x1b", out_empty)
            self.assertIn("empty (0 records)", out_empty)
            self.assertNotIn("ALL CLEAR", out_empty)

    def test_control_chars_and_query_are_not_narrated(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Path(tmp) / "events"
            EvidenceStore(str(ledger)).append(_make_record(
                "203.0.113.42", "/admin?token=hidden", "high", ["\x1b[2J\nspoof"]))
            out = render_plain_brief(str(ledger))
            for value in ("hidden", "\x1b", "\nspoof"):
                self.assertNotIn(value, out)
            ledger.write_text(ledger.read_text().replace("high", "none"))
            self.assertIn("Integrity check failed", render_plain_brief(str(ledger)))

    def test_interactive_walk_is_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Path(tmp) / "evidence.jsonl"
            store = EvidenceStore(str(ledger))
            store.append(_make_record("203.0.113.42", "/wp-login.php", "high", ["wordpress_canary"]))
            store.append(_make_record("198.51.100.19", "/admin", "medium", ["admin_probe"]))
            before_files = set(os.listdir(tmp))

            inp = io.StringIO("n\np\ne\nq\n")
            out = io.StringIO()
            code = run_brief(str(ledger), plain=False, in_stream=inp, out_stream=out)
            self.assertEqual(code, 0)
            text = out.getvalue()
            self.assertNotIn("\x1b", text)
            self.assertIn("Event 2 of 2", text)
            self.assertIn("Event 1 of 2", text)
            self.assertIn("root-justice export-report", text)
            self.assertIn("nothing written", text)
            self.assertEqual(set(os.listdir(tmp)), before_files)


if __name__ == "__main__":
    unittest.main()
