"""Read-only plain-English incident narrator for keyboard, screen-reader, and voice operators."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, TextIO

from .appaudit import looks_secret
from .evidence import EvidenceStore


def _is_flagged(record: Dict[str, Any]) -> bool:
    sev = str(record.get("severity") or "").strip().lower()
    if sev in {"none", "benign", "info", "low_noise", ""}:
        return bool(record.get("reasons"))
    return True


def _plain(value: object) -> str:
    text = "".join(ch if ch.isprintable() else " " for ch in str(value))
    return "[redacted]" if looks_secret(text) else text[:240]


def _format_event(index: int, total: int, record: Dict[str, Any]) -> str:
    ip = record.get("attributed_ip") or "unknown source"
    method = record.get("method") or "REQUEST"
    path = str(record.get("path") or "/").split("?")[0].split("#")[0]
    severity = str(record.get("severity") or "unknown").upper()
    ts = record.get("timestamp_utc") or "unknown time"
    reasons = record.get("reasons") or []
    if isinstance(reasons, str):
        reasons = [reasons]
    reason_text = ", ".join(str(r) for r in reasons) if reasons else "flagged traffic"
    action = record.get("action_taken") or "logged"
    reportable = "yes (ready for human-reviewed export)" if record.get("is_reportable") else "no"
    return (
        f"Event {index + 1} of {total}: {_plain(severity)} severity at {_plain(ts)}. "
        f"Source IP {_plain(ip)} sent {_plain(method)} {_plain(path)}. "
        f"Reason: {_plain(reason_text)}. "
        f"Action taken: {_plain(action)}. "
        f"Reportable: {reportable}."
    )


def render_plain_brief(evidence_path: str, *, enforce: bool = False) -> str:
    """Build a strictly read-only, ANSI-free plain-English briefing from an evidence ledger."""
    path = Path(evidence_path)
    lines: List[str] = ["Root Justice Incident Briefing (Read-Only)"]

    lines.append("Defense Squad: Live status unknown. This briefing reads saved evidence only.")
    if not path.is_file():
        lines.append("Ledger status: No evidence ledger found. Check the evidence path.")
        return "\n".join(lines)

    store = EvidenceStore(str(path))
    if not store.verify_chain()["intact"]:
        lines.append("Integrity check failed. Preserve the ledger and review the original records.")
        return "\n".join(lines)
    records = store.records()
    if not records:
        lines.append("Ledger is empty (0 records). Check that the shield is recording events.")
        return "\n".join(lines)

    flagged = [r for r in records if _is_flagged(r)]
    mode = "Enforce" if enforce else "Log-Only"
    lines.append(f"Selected mode: {mode}. Ledger intact. {len(records)} records, {len(flagged)} flagged.")
    if not flagged:
        lines.append("ALL CLEAR for this ledger. All recorded activity was benign.")
    else:
        lines.append("Review flagged events before taking action.")
        for idx, rec in enumerate(flagged):
            lines.append("  " + _format_event(idx, len(flagged), rec))
    return "\n".join(lines)


def run_brief(
    evidence_path: str,
    *,
    plain: bool = False,
    enforce: bool = False,
    in_stream: TextIO | None = None,
    out_stream: TextIO | None = None,
) -> int:
    """Run the read-only incident narrator in plain or interactive keyboard mode."""
    out = out_stream if out_stream is not None else sys.stdout
    inp = in_stream if in_stream is not None else sys.stdin

    summary = render_plain_brief(evidence_path, enforce=enforce)
    print(summary, file=out)

    if plain:
        return 0

    path = Path(evidence_path)
    if not path.exists():
        return 0

    store = EvidenceStore(str(path))
    if not store.verify_chain()["intact"]:
        return 1
    flagged = [r for r in store.records() if _is_flagged(r)]
    if not flagged:
        return 0

    idx = 0
    print(
        "\nKeyboard controls (read-only): [n] next event, [p] previous event, "
        "[e] prepare human-reviewed export command, [s] repeat summary, [q] quit.",
        file=out,
    )
    print(_format_event(idx, len(flagged), flagged[idx]), file=out)

    while True:
        print("brief> ", end="", flush=True, file=out)
        raw = inp.readline()
        if not raw:
            break
        cmd = raw.strip().lower()
        if cmd in {"q", "quit", "exit"}:
            print("Closing briefing. No files were modified.", file=out)
            break
        if cmd in {"n", "next"}:
            if idx + 1 < len(flagged):
                idx += 1
                print(_format_event(idx, len(flagged), flagged[idx]), file=out)
            else:
                print(f"Already at last event ({len(flagged)} of {len(flagged)}).", file=out)
        elif cmd in {"p", "prev", "previous"}:
            if idx > 0:
                idx -= 1
                print(_format_event(idx, len(flagged), flagged[idx]), file=out)
            else:
                print(f"Already at first event (1 of {len(flagged)}).", file=out)
        elif cmd in {"s", "summary"}:
            print(summary, file=out)
        elif cmd in {"e", "export"}:
            print(
                "Human-reviewed export (read-only preview - nothing written): "
                f"root-justice export-report --evidence {_plain(path)} --reviewed-by \"<Your Name>\" --export-dir ./reviewed-bundle",
                file=out,
            )
        else:
            print("Unknown command. Use n (next), p (previous), e (export preview), s (summary), or q (quit).", file=out)

    return 0
