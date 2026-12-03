"""Observe-only behavioral detector for version 2 file records."""
from collections import defaultdict, deque
from pathlib import PurePath

CONTENT_WINDOW = 20.0
MUTATION_WINDOW = 5.0
ATOMIC_WINDOW = 0.1
REPLACEMENT_ENTROPY = 7.5
MIN_ENTROPY_TARGETS = 3
MIN_BINARY_TARGETS = 5
MIN_MUTATION_TARGETS = 6


def verified_actor(row):
    attribution = row.get("attribution", {})
    identity = attribution.get("identity")
    if attribution.get("status") == "verified" and identity:
        return tuple(sorted(identity.items()))
    return None


def content_features(row):
    baseline, current = row.get("baseline"), row.get("current")
    if not baseline or not current:
        return ()
    size = baseline["bytes"]
    if (min(size, current["bytes"]) < 256 or abs(size - current["bytes"]) > size / 8
            or baseline["sha256"] == current["sha256"]):
        return ()
    if row["entropy_delta"] is not None and row["entropy_delta"] >= 1.5:
        return ("entropy_overwrites",)
    baseline_blocks, current_blocks = baseline.get("sample_blocks", []), current.get("sample_blocks", [])
    if (current["bytes"] == size and min(baseline["entropy"], current["entropy"]) >= REPLACEMENT_ENTROPY
            and len(baseline_blocks) == len(current_blocks) == 4
            and sum(before != after for before, after in zip(baseline_blocks, current_blocks, strict=True)) >= 3):
        return ("binary_overwrites",)
    return ()


class DetectorV2:
    version = "v2"

    def __init__(self):
        self.events = deque()
        self.writes = {}
        self.previous = None
        self.last_alert = -float("inf")

    def classify_content(self, row):
        return content_features(row)

    def event_features(self, row, evidence, now, flags, actor):
        path = row["path"]
        features = ()
        references = [evidence]
        atomic = False
        if "CLOSE_WRITE" in flags:
            self.writes[path] = now, evidence
            features = self.classify_content(row)
        elif "MOVED_TO" in flags and row.get("baseline") and self.previous:
            prev, prev_evidence, prev_actor = self.previous
            source = self.writes.get(prev["path"])
            # inotifywait exposes directions without a rename cookie. Adjacency is a heuristic.
            if ("MOVED_FROM" in prev["event_flags"] and not prev.get("baseline") and source
                    and 0 <= now - prev["detector_ns"] / 1e9 <= ATOMIC_WINDOW
                    and 0 <= now - source[0] <= MUTATION_WINDOW
                    and PurePath(path).parent == PurePath(prev["path"]).parent
                    and (not actor or not prev_actor or actor == prev_actor)):
                atomic = True
                features = self.classify_content(row)
                references = [source[1], prev_evidence, evidence]
        elif flags.intersection({"DELETE", "MOVED_FROM"}) and row.get("baseline"):
            write = self.writes.get(path)
            if write and 0 <= now - write[0] <= MUTATION_WINDOW:
                features = ("write_then_disrupt",)
                references = [write[1], evidence]
        return features, references, atomic, path

    def matched_rules(self, targets):
        matches = []
        if len(targets["entropy_overwrites"]) >= MIN_ENTROPY_TARGETS:
            matches.append("distinct comparable-size content changes with baseline-relative entropy rise")
        if len(targets["binary_overwrites"]) >= MIN_BINARY_TARGETS:
            matches.append("distinct same-size high-entropy files with three or more changed sample blocks")
        if len(targets["write_then_disrupt"]) >= MIN_MUTATION_TARGETS:
            matches.append("distinct baseline paths written then renamed away or deleted")
        return matches

    def observe(self, row, evidence):
        now = row["detector_ns"] / 1e9
        path = row["path"]
        actor = verified_actor(row)
        while self.events and now - self.events[0][0] > CONTENT_WINDOW:
            expired = self.events.popleft()
            if self.writes.get(expired[1]) == (expired[0], expired[4][-1]):
                del self.writes[expired[1]]

        features, references, atomic, target = self.event_features(row, evidence, now, set(row["event_flags"]), actor)
        self.previous = row, evidence, actor
        self.events.append((now, path, actor, features, references, atomic, target))
        if not features or now - self.last_alert < MUTATION_WINDOW:
            return None

        targets = defaultdict(set)
        contributing = []
        atomic_paths = set()
        for when, _, observed_actor, kinds, refs, replacement, target in self.events:
            if observed_actor != actor:
                continue
            if replacement:
                atomic_paths.add(target)
            for kind in kinds:
                if kind != "write_then_disrupt" or now - when <= MUTATION_WINDOW:
                    targets[kind].add(target)
                    contributing.extend(refs)
        matches = self.matched_rules(targets)
        if not matches:
            return None
        self.last_alert = now
        return {"detector_version": self.version, "matched_rules": matches,
                "entropy_overwrite_paths": len(targets["entropy_overwrites"]),
                "binary_overwrite_paths": len(targets["binary_overwrites"]),
                "write_then_disrupt_paths": len(targets["write_then_disrupt"]),
                "probable_atomic_replacement_paths": len(atomic_paths),
                "content_window_seconds": CONTENT_WINDOW, "mutation_window_seconds": MUTATION_WINDOW,
                "verified_sensor_actor": dict(actor) if actor else None,
                **self.extra_signals(targets)}, sorted(set(contributing))

    def extra_signals(self, targets):
        return {}
