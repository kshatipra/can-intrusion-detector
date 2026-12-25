"""Tries each attack many times and counts how often it is found."""

import random
from statistics import median

from detector import Detector
from traffic import ATTACKS, normal

ROUNDS = 100
SECONDS, START, END = 20.0, 10.0, 12.0  # 20 s of driving, the attack is from second 10 to 12


def main() -> None:
    rng = random.Random(1)
    detector = Detector(normal(60, rng))

    false_alarms = sum(len(detector.run(normal(SECONDS, rng))) for _ in range(ROUNDS))
    print(f"normal driving: {false_alarms} false alarms in {ROUNDS * SECONDS / 60:.0f} minutes\n")

    print("attack       found  after (typical)  alert")
    for name, attack in ATTACKS.items():
        delays, kinds = [], set()
        for _ in range(ROUNDS):
            alerts = detector.run(attack(normal(SECONDS, rng), START, END, rng))
            during = [alert for alert in alerts if START <= alert.time < END + 0.2]
            if during:
                delays.append(during[0].time - START)
                kinds.add(during[0].kind)
        typical = f"{median(delays) * 1000:.0f} ms" if delays else "-"
        print(f"{name:11} {len(delays):3}/{ROUNDS}  {typical:>15}  {', '.join(sorted(kinds)) or '-'}")


if __name__ == "__main__":
    main()
