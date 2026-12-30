"""Offline, advisory-only timeline for verified ledgers and normalized alert exports."""

from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import json
from pathlib import Path

from .appaudit import AppAuditLedger, REDACTED, sanitize_record
from .evidence import EvidenceStore


def _utc(value):
    if not isinstance(value, str):
        raise ValueError("expected an ISO-8601 timestamp")
    stamp = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    if stamp.tzinfo is None:
        raise ValueError("timestamps must include a UTC offset")
    return stamp.astimezone(timezone.utc)


def _external(path):
    if not path or not Path(path).is_file():
        return []
    text = Path(path).read_text(encoding="utf-8-sig").strip()
    rows = json.loads(text) if text.startswith("[") else [
        json.loads(line) for line in text.splitlines() if line.strip()
    ]
    if not all(isinstance(row, dict) for row in rows):
        raise ValueError("expected JSON alert objects")
    return rows


def _identifiers(record):
    ip = record.get("attributed_ip") or record.get("ip")
    if isinstance(ip, str) and "%" not in ip:
        try:
            addr = ip_address(ip)
            if not addr.is_unspecified:
                yield ("ip", str(addr))
        except ValueError:
            pass
    actor = record.get("actor")
    if isinstance(actor, str):
        actor = {"user_id": actor}
    for who in (record, actor, record.get("target")):
        if isinstance(who, dict):
            for field in ("user_id", "email_hash"):
                value = who.get(field)
                if isinstance(value, str) and value.strip() and value not in (REDACTED, "unknown"):
                    yield (field, value)


def _event(source, row, index):
    # Only the fixed labels and source positions are released in reports.
    record, _ = sanitize_record(row)
    stamp = _utc(record.get("ts") or record.get("timestamp_utc"))
    kind = record.get("kind")
    target = record.get("target") or {}
    elevated = (kind == "auth.role_change" and isinstance(target, dict)
                and target.get("role_after") in ("admin", "owner", "dev")
                and target.get("role_after") != target.get("role_before"))
    suspicious = (record.get("severity") in ("medium", "high", "critical")
                  or kind in ("auth.sign_in_failed", "webhook.rejected", "token.rejected", "security.signal")
                  or (source in ("idp", "edr") and record.get("severity") is None))
    if elevated:
        label = "privilege_grant"
    elif kind == "auth.sign_in":
        label = "sign_in"
    elif suspicious:
        label = "alert"
    else:
        label = "activity"
    return stamp, set(_identifiers(record)), {
        "source": source, "position": index, "ts": stamp.isoformat(), "event": label,
    }


def correlate(*, edge=(), app=(), idp=(), edr=(), window_seconds=300, stale_seconds=86400, now=None):
    """Group by shared identifiers within a fixed window from the first event."""
    if window_seconds <= 0 or stale_seconds <= 0:
        raise ValueError("window and stale intervals must be positive")
    clock = now or datetime.now(timezone.utc)
    events = []
    missing = []
    for source, rows in (("edge", edge), ("app", app), ("idp", idp), ("edr", edr)):
        fresh = False
        for index, row in enumerate(rows, 1):
            event = _event(source, row, index)
            if timedelta(0) <= clock - event[0] <= timedelta(seconds=stale_seconds):
                fresh = True
            if event[1] and event[2]["event"] != "activity":
                events.append(event)
        if source in ("idp", "edr") and not fresh:
            missing.append(source)

    groups, latest = [], {}
    for stamp, keys, event in sorted(events, key=lambda item: item[0]):
        candidates = {latest[key] for key in keys if key in latest}
        active = sorted(i for i in candidates
                        if (stamp - groups[i][0]).total_seconds() <= window_seconds)
        if not active:
            active = [len(groups)]
            groups.append((stamp, set(), []))
        first = active[0]
        _, members, timeline = groups[first]
        for other in active[1:]:
            _, old_keys, old_events = groups[other]
            members.update(old_keys)
            timeline.extend(old_events)
            for key in old_keys:
                latest[key] = first
            old_events.clear()
        members.update(keys)
        timeline.append(event)
        for key in keys:
            latest[key] = first

    incidents = []
    for _, _, timeline in groups:
        labels = {item["event"] for item in timeline}
        if len(timeline) < 2 or not labels.intersection({"alert", "privilege_grant"}):
            continue
        incidents.append({
            "severity": "critical" if "privilege_grant" in labels else "high",
            "recommended_action": "alert_owner",
            "events": sorted(timeline, key=lambda item: _utc(item["ts"])),
        })
    return {"missing_sources": missing, "incidents": incidents}


def report(args):
    inputs = {}
    for name, cls in (("edge", EvidenceStore), ("app", AppAuditLedger)):
        path = args.evidence if name == "edge" else args.app_ledger
        if path:
            if not Path(path).is_file():
                raise ValueError(f"missing {name} ledger")
            store = cls(path)
            result = store.verify_chain() if name == "edge" else store.verify()
            if not result["intact"]:
                raise ValueError(f"{name} ledger failed verification")
            inputs[name] = store.records()
    return correlate(**inputs, idp=_external(args.idp), edr=_external(args.edr),
                     window_seconds=args.window_seconds, stale_seconds=args.stale_seconds)
