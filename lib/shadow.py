"""Side-by-side file detection without a response capability."""
import resource
import time

from detection import make_detector
from forensic import file_alert


class ShadowComparison:
    def __init__(self, versions):
        self.versions = versions
        self.canary = dict.fromkeys(versions, False)
        self.timing = {version: dict(events=0, wall_ns=0, cpu_ns=0, max_wall_ns=0) for version in versions}
        self.reset()

    def reset(self):
        self.detectors = {version: make_detector(version) for version in self.versions}

    def observe(self, row):
        alerts, elapsed = {}, {}
        for version, detector in self.detectors.items():
            cpu_start = time.thread_time_ns()
            start = time.perf_counter_ns()
            self.canary[version], alert = file_alert(detector, row, self.canary[version])
            wall = time.perf_counter_ns() - start
            cpu = time.thread_time_ns() - cpu_start
            elapsed[version] = wall
            metrics = self.timing[version]
            metrics["events"] += 1
            metrics["wall_ns"] += wall
            metrics["cpu_ns"] += cpu
            metrics["max_wall_ns"] = max(metrics["max_wall_ns"], wall)
            if alert:
                rule, evidence, fields = alert
                alerts[version] = dict(rule=rule, evidence=evidence, **fields)
        if alerts:
            return {"trigger_seq": row["seq"], "alerts": alerts, "decision_agreement": len(alerts) == len(self.versions),
                    "processing_ns": elapsed}

    def profile(self):
        return {"detectors": self.timing, "shared_peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
