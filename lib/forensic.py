"""Read-only incident analysis over a verified ledger snapshot."""
import hashlib
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from detection import CANARY, behavioral_matches, canary_transition, make_detector
from phase2 import AuthMonitor, settings

RULES = {
    "behavioral_correlation": "Distinct writes combined with entropy rises or rename/delete activity",
    "canary_integrity": "Canary fingerprint diverged from the baseline",
    "ssh_brute_force": "Per-source failed authentication threshold reached in the configured window",
}


def terminal_text(text):
    return "".join(char if char.isprintable() else ascii(char)[1:-1] for char in text)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode()).hexdigest()


def detector_fingerprint():
    directory = Path(__file__).resolve().parent
    return digest({name: hashlib.sha256((directory / name).read_bytes()).hexdigest()
                   for name in ("detection.py", "detection_v2.py", "detection_v21.py",
                                "sentinel.py", "phase2.py", "shadow.py")})


def provenance(cfg):
    version = cfg.get("detector_version", "v1")
    files = ("detection.py", "phase2.py")
    versions = cfg.get("shadow_detectors", (version,))
    if any(item != "v1" for item in versions):
        files += ("detection_v2.py",)
    if "v2.1" in versions:
        files += ("detection_v21.py",)
    rule_sources = {name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
                    for name in files}
    return {"replay_schema": 1, "detector_version": version, "detector_sha256": detector_fingerprint(),
            "rules_sha256": digest(rule_sources),
            "shadow_detectors": cfg.get("shadow_detectors", []),
            "configuration_sha256": digest({key: str(value) if isinstance(value, Path) else value
                                            for key, value in cfg.items()}),
            "ssh_policy": {key: cfg["policy"][key] for key in ("ssh_window", "ssh_threshold")},
            "sensors": {"filesystem": "inotify and periodic reconciliation",
                        "audit_log": str(cfg["audit_log"]), "auth_log": cfg["policy"]["auth_log"]}}


def incident_context(records, incident_id):
    incidents = [row for row in records if row["kind"] == "incident" and row["id"] == incident_id]
    if len(incidents) != 1:
        raise ValueError("incident not found or ID is not unique")
    incident = incidents[0]
    references = incident["evidence"]
    if (not isinstance(references, list) or not references
            or any(type(seq) is not int or not 0 < seq < incident["seq"] for seq in references)
            or len(set(references)) != len(references)):
        raise ValueError("incident evidence references must be unique earlier sequence IDs")
    by_seq = {row["seq"]: row for row in records}
    expected = "ssh_failure" if incident["rule"] == "ssh_brute_force" else "file"
    if any(seq not in by_seq or by_seq[seq]["kind"] != expected for seq in references):
        raise ValueError("incident has missing or incompatible evidence")
    evidence = [by_seq[seq] for seq in references]
    response = [row for row in records if row.get("incident_id") == incident_id
                or row.get("action", {}).get("incident_id") == incident_id]
    action_ids = {row["action"]["id"] for row in response if "action" in row}
    response.extend(row for row in records if row.get("action_id") in action_ids and row not in response)
    for row in response:
        authorization = row.get("action", {}).get("authorization", {})
        linked = [item["evidence_seq"] for item in authorization.get("qualifying_evidence", [])]
        if "evidence_seq" in row:
            linked.append(row["evidence_seq"])
        if any(seq not in references for seq in linked):
            raise ValueError("response references evidence outside the incident")
    session = next((row for row in reversed(records[:incident["seq"] - 1])
                    if row["kind"] == "watch_session"), None)
    return incident, evidence, response, session


def file_alert(detector, row, canary_bad):
    if row["path"] == CANARY:
        canary_bad, alerted = canary_transition(canary_bad, row["baseline"], row["current"])
        return canary_bad, ("canary_integrity", [row["seq"]], {"path": CANARY}) if alerted else None
    if row["source"] != "inotify":
        return canary_bad, None
    result = detector.observe(row, row["seq"])
    if result:
        signals, evidence = result
        return canary_bad, ("behavioral_correlation", evidence, {"signals": signals})
    return canary_bad, None


def replay_alerts(rows, session, variant="full", rule=None, version=None):
    version = version or session.get("detector_version", "v1")
    detector = make_detector(version, variant)
    auth = AuthMonitor(settings(session["ssh_policy"])) if rule == "ssh_brute_force" else None
    generation, canary_bad = None, False
    for row in rows:
        event = None
        if row["kind"] == "coverage" and row["reason"] in {"periodic", "inotify_queue_overflow"}:
            detector = make_detector(version, variant)
        elif (row["kind"] == "file" and auth is None
              and (variant != "file-rate-only" or row["path"] != CANARY)):
            canary_bad, event = file_alert(detector, row, canary_bad)
        elif row["kind"] == "ssh_failure" and auth is not None:
            if generation != row["auth_generation"]:
                auth = AuthMonitor(settings(session["ssh_policy"]))
                generation = row["auth_generation"]
            if evidence := auth.add(row, row["seq"]):
                event = ("ssh_brute_force", evidence, {"source_ip": row["source_ip"],
                                                       "window_seconds": auth.window, "threshold": auth.threshold})
        if event and (rule is None or rule == event[0]):
            yield {"trigger_seq": row["seq"], "rule": event[0], "evidence": event[1], **event[2]}


def replay_incident(records, incident, evidence, session):
    result = {"incident_id": incident["id"], "scope": "recorded detector inputs only",
              "detector_version": session.get("detector_version", "v1") if session else None,
              "recorded_detector_sha256": session.get("detector_sha256") if session else None,
              "recorded_rules_sha256": session.get("rules_sha256") if session else None,
              "recorded_configuration_sha256": session.get("configuration_sha256") if session else None,
              "current_detector_sha256": detector_fingerprint(), "missing_context": [], "differences": []}
    gaps = result["missing_context"]
    if not session or session.get("replay_schema") != 1 or min(row["seq"] for row in evidence) <= session["seq"]:
        gaps.append("supported detector session metadata is missing")
    if incident["rule"] not in RULES:
        gaps.append("incident rule is unsupported")
    if session and incident.get("detector_version", "v1") != result["detector_version"]:
        gaps.append("incident and recorded session detector versions disagree")
    if gaps:
        return dict(result, status="inconclusive")
    rule = incident["rule"]
    rows = records[session["seq"]:incident["seq"]]
    try:
        expected = []
        for row in rows:
            if row["kind"] != "incident" or row["rule"] != rule:
                continue
            _, refs, _, _ = incident_context(records, row["id"])
            fields = {"behavioral_correlation": ("signals",), "canary_integrity": ("path",),
                      "ssh_brute_force": ("source_ip", "window_seconds", "threshold")}[rule]
            expected.append({"trigger_seq": refs[-1]["seq"], "rule": rule,
                             "evidence": row["evidence"], **{key: row[key] for key in fields}})
        actual = list(replay_alerts(rows, session, rule=rule))
    except (KeyError, TypeError, ValueError) as error:
        gaps.append(f"invalid or missing replay input: {error}")
        return dict(result, status="inconclusive")
    expected_by_seq, actual_by_seq = defaultdict(list), defaultdict(list)
    for row in expected:
        expected_by_seq[row["trigger_seq"]].append(row)
    for row in actual:
        actual_by_seq[row["trigger_seq"]].append(row)
    for seq in sorted(expected_by_seq.keys() | actual_by_seq.keys()):
        recorded, replayed = expected_by_seq.get(seq), actual_by_seq.get(seq)
        if recorded != replayed:
            result["differences"].append({"trigger_seq": seq, "recorded": recorded, "replayed": replayed})
    same_version = result["current_detector_sha256"] == result["recorded_detector_sha256"]
    if not same_version:
        gaps.append("recorded detector version differs from the installed version")
    result["coverage"] = [row for row in rows if row["kind"] == "coverage" and row["reason"] != "startup"]
    return dict(result, status="diverged" if result["differences"] else "matched" if same_version else "inconclusive",
                recorded_alerts=len(expected), replayed_alerts=len(actual))


def describe(command, records, incident_id):
    incident, evidence, response, session = incident_context(records, incident_id)
    if command == "verify":
        return {"incident_id": incident_id, "verified": True, "evidence_seq": incident["evidence"]}
    if command == "replay":
        return replay_incident(records, incident, evidence, session)
    if command == "timeline":
        coverage = [row for row in records if row["kind"] == "coverage"
                    and (session["seq"] if session else evidence[0]["seq"]) <= row["seq"] <= incident["seq"]]
        entries = ([session] if session else []) + coverage + evidence + [incident] + response
        return {"incident_id": incident_id, "events": sorted(entries, key=lambda row: (
            row.get("observed_ns", row["time_ns"]), row["seq"])),
                "missing_context": [] if session else ["detector session metadata unavailable"]}
    attribution = [{"evidence_seq": row["seq"], "sensor": row.get("source", "openssh"),
                    "attribution": row.get("attribution", {"status": "unavailable"})} for row in evidence]
    signals = incident.get("signals")
    matches = []
    if incident["rule"] == "behavioral_correlation" and signals and "matched_rules" in signals:
        matches = signals["matched_rules"]
    elif incident["rule"] == "behavioral_correlation" and signals:
        mutations = {row["path"] for row in evidence if {"rename", "delete"}.intersection(row["operations"])}
        matches = behavioral_matches("full", signals["write_paths"], signals["entropy_rise_paths"], len(mutations))
    elif incident["rule"] == "ssh_brute_force":
        matches = [f"{len(evidence)} failures for {incident['source_ip']} "
                   f"against threshold {incident['threshold']} in {incident['window_seconds']}s"]
    return {"incident_id": incident_id, "rule": incident["rule"], "explanation": RULES.get(incident["rule"]),
            "evidence": attribution, "signals": signals, "current_rule_matches": matches,
            "incident": incident, "session": session, "response": response}


def human_report(command, result):
    lines = [f"{command.capitalize()} for {result['incident_id']}"]
    if command == "timeline":
        for row in result["events"]:
            timestamp = row.get("observed_ns", row["time_ns"])
            seconds, nanos = divmod(timestamp, 10**9)
            utc = datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
            state = row.get("attribution", {}).get("status", "")
            lines.append(f"{utc}.{nanos:09}Z  #{row['seq']}  {row['kind']}  "
                         f"{row.get('source', '')} {row.get('path', row.get('rule', ''))} {state}".rstrip())
    elif command == "explain":
        lines.append(result["explanation"] or "Recorded rule has no installed explanation.")
        lines.extend(result["current_rule_matches"])
        lines.append(f"Signals: {result['signals']}")
        for row in result["evidence"]:
            attribution = row["attribution"]
            lines.append(f"#{row['evidence_seq']} {row['sensor']}: {attribution['status']} "
                         f"{attribution.get('identity', attribution.get('candidates', ''))}")
        for row in result["response"]:
            lines.append(f"#{row['seq']} {row['kind']} {row.get('reason', row.get('outcome', ''))}".rstrip())
    elif command == "replay":
        lines.append(f"{result['status']} ({result['scope']})")
        lines.extend(json.dumps(row, sort_keys=True) for row in result["differences"])
    else:
        lines.append(f"Verified hash chain and evidence references {result['evidence_seq']}")
    lines.extend(result.get("missing_context", []))
    return "\n".join(map(terminal_text, lines))
