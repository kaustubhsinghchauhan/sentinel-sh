"""Observe-only file context and ordered rename lineage for Detector v2.1."""
from pathlib import PurePath

from detection_v2 import ATOMIC_WINDOW, MIN_BINARY_TARGETS, MUTATION_WINDOW, DetectorV2

MIN_FORMAT_LOSS_TARGETS = 2


def format_hint(sample):
    """Recognize a few stable header signatures without parsing or retaining bytes."""
    if sample.startswith(b"RIFF") and sample[8:12] == b"WAVE":
        return "wave"
    for prefix, name in ((b"\x89PNG\r\n\x1a\n", "png"), (b"PK\x03\x04", "zip"),
                         (b"\x1f\x8b\x08", "gzip"), (b"%PDF-", "pdf")):
        if sample.startswith(prefix):
            return name
    return None


class DetectorV21(DetectorV2):
    version = "v2.1"

    def __init__(self):
        super().__init__()
        self.departures = {}
        self.destinations = {}
        self.consumed_origins = {}

    def classify_content(self, row):
        features = super().classify_content(row)
        baseline, current = row.get("baseline"), row.get("current")
        if (features and baseline.get("format_hint") and "format_hint" in current
                and current["format_hint"] != baseline["format_hint"]):
            return (*features, "format_losses")
        return features

    def event_features(self, row, evidence, now, flags, actor):
        path = row["path"]
        baseline, current = row.get("baseline") or {}, row.get("current") or {}
        object_id = current.get("file_identity")
        self.departures = {name: entry for name, entry in self.departures.items()
                           if 0 <= now - entry[0] <= ATOMIC_WINDOW}
        self.destinations = {name: entry for name, entry in self.destinations.items()
                             if 0 <= now - entry[0] <= MUTATION_WINDOW}
        self.consumed_origins = {key: when for key, when in self.consumed_origins.items()
                                 if 0 <= now - when <= MUTATION_WINDOW}
        if flags.intersection({"MOVED_FROM", "DELETE"}):
            self.destinations.pop(path, None)
        if "MOVED_FROM" in flags and baseline.get("file_identity"):
            key = path, tuple(baseline["file_identity"])
            if key not in self.consumed_origins:
                self.departures.setdefault(path, (now, baseline, evidence, actor))
        if "MOVED_TO" in flags:
            prior = self.destinations.get(path)
            if prior and prior[2]["file_identity"] != object_id:
                self.destinations.pop(path)
            if object_id and not baseline and path not in self.destinations:
                matches = [(name, entry) for name, entry in self.departures.items()
                           if name != path and entry[1]["file_identity"] == object_id
                           and (not actor or not entry[3] or actor == entry[3])]
                if len(matches) == 1:
                    origin, (when, previous, origin_evidence, _) = matches[0]
                    del self.departures[origin]
                    self.consumed_origins[(origin, tuple(object_id))] = when
                    self.destinations[path] = now, origin, previous, origin_evidence, evidence, actor
        if "CLOSE_WRITE" in flags and path in self.destinations:
            _, origin, previous, origin_evidence, destination_evidence, move_actor = self.destinations.pop(path)
            if (not baseline and object_id == previous["file_identity"]
                    and (not actor or not move_actor or actor == move_actor)):
                comparable = dict(row, baseline=previous, entropy_delta=current["entropy"] - previous["entropy"])
                features, refs, atomic, _ = super().event_features(comparable, evidence, now, flags, actor)
                if features:
                    return (*features, "rename_overwrites"), [origin_evidence, destination_evidence, *refs], atomic, origin
        return super().event_features(row, evidence, now, flags, actor)

    def matched_rules(self, targets):
        binary = targets["binary_overwrites"]
        paths = [PurePath(path) for path in binary]
        diverse = len({path.parent for path in paths}) >= 2 and len({path.suffix.casefold() for path in paths}) >= 2
        qualified = targets if diverse else targets | {"binary_overwrites": set()}
        matches = super().matched_rules(qualified)
        if len(targets["format_losses"]) >= MIN_FORMAT_LOSS_TARGETS:
            matches.append("distinct strong overwrites with loss of a recognized baseline header")
        return matches

    def extra_signals(self, targets):
        return {"format_loss_paths": len(targets["format_losses"]),
                "rename_before_overwrite_paths": len(targets["rename_overwrites"]),
                "binary_context_minimum_paths": MIN_BINARY_TARGETS}
