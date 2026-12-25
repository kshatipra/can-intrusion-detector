"""Learns from normal traffic how often each message comes, then looks for anything unusual.

It uses only the CAN ID and the time. The content of the messages is not checked.
"""

from collections import defaultdict
from dataclasses import dataclass
from statistics import median

from traffic import Frame

TOO_EARLY = 0.5       # an interval shorter than this share of the usual one is suspicious ...
EARLY_COUNT = 3    # ... and this many of them
WINDOW = 6            # ... among the last 6 messages with this ID are an alert
MISSING_PERIODS = 5   # a message that is missing for this many periods is an alert
QUIET_TIME = 1.0      # seconds until the same alert is given again


@dataclass(frozen=True)
class Alert:
    time: float
    kind: str  # unknown ID, too many or missing
    id: int


class Detector:
    def __init__(self, normal_traffic: list[Frame]):
        times = defaultdict(list)
        for frame in normal_traffic:
            times[frame.id].append(frame.time)
        # The median, because a few late messages should not change the result.
        self.periods = {can_id: median(b - a for a, b in zip(t, t[1:]))
                        for can_id, t in times.items() if len(t) >= 3}
        if not self.periods:
            raise ValueError("not enough normal traffic to learn from")

    def run(self, frames: list[Frame]) -> list[Alert]:
        if not frames:
            return []
        alerts: list[Alert] = []
        last_alert: dict[tuple[str, int], float] = {}
        last_seen = {can_id: frames[0].time for can_id in self.periods}
        early: dict[int, list[bool]] = {can_id: [] for can_id in self.periods}
        seen_before = set()

        def alert(time: float, kind: str, can_id: int) -> None:
            if time - last_alert.get((kind, can_id), float("-inf")) >= QUIET_TIME:
                last_alert[kind, can_id] = time
                alerts.append(Alert(time, kind, can_id))

        for frame in frames:
            # Any message is a good moment to check whether another one is overdue.
            for can_id, period in self.periods.items():
                if frame.time - last_seen[can_id] > MISSING_PERIODS * period:
                    alert(frame.time, "missing", can_id)

            if frame.id not in self.periods:
                alert(frame.time, "unknown ID", frame.id)
                continue
            if frame.id in seen_before:
                interval = frame.time - last_seen[frame.id]
                recent = early[frame.id]
                recent.append(interval < TOO_EARLY * self.periods[frame.id])
                del recent[:-WINDOW]
                if sum(recent) >= EARLY_COUNT:
                    alert(frame.time, "too many", frame.id)
            seen_before.add(frame.id)
            last_seen[frame.id] = frame.time
        return alerts
