"""Shared live and offline filesystem detection rules."""
from collections import deque
import math

CANARY = ".sentinel-canary"
VARIANTS = ("canary-only", "file-rate-only", "canary-plus-entropy", "full")
DETECTOR_VERSIONS = ("v1", "v2", "v2.1")


def behavioral_matches(variant, writes, entropy_rises, mutation_paths):
    if writes < 6:
        return []
    if variant == "file-rate-only":
        return ["six or more distinct writes"]
    matches = []
    if variant in {"canary-plus-entropy", "full"} and entropy_rises >= 4:
        matches.append("six or more distinct writes and four or more baseline-relative entropy rises")
    if variant == "full" and mutation_paths >= 6:
        matches.append("six or more distinct writes and six or more renamed or deleted paths")
    return matches


class Detector:
    def __init__(self, variant="full"):
        if variant not in VARIANTS:
            raise ValueError(f"unknown file detector variant: {variant}")
        self.variant = variant
        self.window = deque()
        self.last_alert = -math.inf

    def add(self, now, relative, operations, delta, evidence):
        self.window.append((now, relative, operations, delta, evidence))
        while self.window and now - self.window[0][0] > 5:
            self.window.popleft()
        writes = {path for _, path, ops, _, _ in self.window if "write" in ops}
        renames = {path for _, path, ops, _, _ in self.window if "rename" in ops}
        deletes = {path for _, path, ops, _, _ in self.window if "delete" in ops}
        rises = {path for _, path, _, change, _ in self.window if change is not None and change >= 1.5}
        signals = {"write_paths": len(writes), "rename_paths": len(renames),
                   "delete_paths": len(deletes), "entropy_rise_paths": len(rises),
                   "window_seconds": 5, "entropy_delta_threshold": 1.5}
        match = behavioral_matches(self.variant, len(writes), len(rises), len(renames | deletes))
        if now - self.last_alert >= 5 and match:
            self.last_alert = now
            return signals, [record for _, _, _, _, record in self.window]
        return None

    def observe(self, row, evidence):
        return self.add(row["detector_ns"] / 1e9, row["path"], set(row["operations"]),
                        row["entropy_delta"], evidence)


def make_detector(version="v1", variant="full"):
    if version == "v1":
        return Detector(variant)
    if version == "v2" and variant == "full":
        from detection_v2 import DetectorV2
        return DetectorV2()
    if version == "v2.1" and variant == "full":
        from detection_v21 import DetectorV21
        return DetectorV21()
    raise ValueError(f"unsupported detector {version}/{variant}")


def canary_transition(previous, baseline, current):
    changed = current != baseline
    return changed, changed and not previous


