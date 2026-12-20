"""Read-only plain-English incident narrator for keyboard, screen-reader, and voice operators."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, TextIO

from .dashboard import _build_plain_summary, build_stats
from .evidence import EvidenceStore


def _is_flagged(record: Dict[str, Any]) -> bool:
    sev = str(record.get("severity") or "").strip().lower()
    if sev in {"none", "benign", "info", "low_noise", ""}:
        return bool(record.get("reasons"))
    return True


def _format_event(index: int, total: int, record: Dict[str, Any]) -> str:
    ip = record.get("attributed_ip") or "unknown source"
    method = record.get("method") or "REQUEST"
    path = record.get("path") or "/"
    severity = str(record.get("severity") or "unknown").upper()
    ts = record.get("timestamp_utc") or "unknown time"
    reasons = record.get("reasons") or []
    reason_text = ", ".join(str(r) for r in reasons) if reasons else "flagged traffic"
    action = record.get("action_taken") or "logged"
    reportable = "yes (ready for human-reviewed export)" if record.get("is_reportable") else "no"
    return (
        f"Event {index + 1} of {total}: {severity} severity at {ts}. "
        f"Source IP {ip} sent {method} {path}. "
        f"Reason: {reason_text}. "
        f"Action taken: {action}. "
        f"Reportable: {reportable}."
    )


def render_plain_brief(evidence_path: str, *, enforce: bool = False) -> str:
    """Build a strictly read-only, ANSI-free plain-English briefing from an evidence ledger."""
    path = Path(evidence_path)
    lines: List[str] = ["Root Justice Incident Briefing (Read-Only)"]

    if not path.exists():
        lines.append(f"Ledger status: No evidence ledger found at {path}.")
        lines.append("Verdict: ALL CLEAR - No recorded incidents yet (or shield has not been started).")
        lines.append("Defense Squad: Agent A (Shield) and Agent B (Attribution & Evidence) standing by.")
        lines.append("Next step: Start Root Justice with 'root-justice serve' or run 'root-justice quickstart'.")
        return "\n".join(lines)

    store = EvidenceStore(str(path))
    records = store.records()
    if not records:
        lines.append(f"Ledger status: Evidence ledger at {path} is empty (0 records).")
        lines.append("Verdict: ALL CLEAR - No active attacks detected.")
        lines.append("Defense Squad: Agent A (Shield) and Agent B (Attribution & Evidence) standing guard.")
        lines.append("Next step: No action needed. Everything is running normally.")
        return "\n".join(lines)

    flagged = [r for r in records if _is_flagged(r)]
    stats = build_stats(store, enforce=enforce)
    chain = store.verify_chain()
    intact = bool(chain.get("intact", True))
    reportable_count = sum(1 for r in flagged if r.get("is_reportable"))
    reason_items = list(stats.get("top_reasons") or [])

    _, headline, subline, next_step, _ = _build_plain_summary(
        flagged=len(flagged),
        reportable=reportable_count,
        blocked=int(stats.get("blocked_ips", 0) or 0),
        enforce=enforce,
        intact=intact,
        reason_items=reason_items,
    )

    mode_label = "Enforce" if enforce else "Log-Only"
    chain_label = "intact" if intact else "integrity check failed"
    lines.append(f"Ledger: {path} ({len(records)} total records, {len(flagged)} flagged, chain {chain_label}).")
    lines.append(f"Verdict: {headline}")
    lines.append(f"Summary: {subline}")
    lines.append(f"Defense Squad: Active in {mode_label} mode (2:1 Defender Swarm: Agent A Shield, Agent B Attribution & Evidence).")
    lines.append(f"Next step: {next_step}")

    if not flagged:
        lines.append("Flagged events: None. All recorded activity was benign.")
    else:
        lines.append(f"Flagged events ({len(flagged)}):")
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
                f"root-justice export-report --evidence {path} --reviewed-by \"<Your Name>\" --export-dir ./reviewed-bundle",
                file=out,
            )
        else:
            print("Unknown command. Use n (next), p (previous), e (export preview), s (summary), or q (quit).", file=out)

    return 0
