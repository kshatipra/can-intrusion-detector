"""Simulates the CAN messages in a car, and four attacks on them."""

import random
from dataclasses import dataclass


@dataclass(frozen=True)
class Frame:
    time: float  # seconds
    id: int
    data: bytes
    attack: bool = False  # only for checking the results. The detector never looks at it.


PERIODS = {0x0C4: 0.01, 0x1A0: 0.02, 0x2B0: 0.05, 0x3D1: 0.10, 0x520: 1.00}  # CAN ID: seconds
SPEED_ID = 0x1A0


def speed_data(speed: float) -> bytes:
    """Speed in the first two bytes, in steps of 0.01 km/h."""
    return round(speed * 100).to_bytes(2, "big") + bytes(6)


def normal(seconds: float, rng: random.Random) -> list[Frame]:
    frames = []
    for can_id, period in PERIODS.items():
        time = rng.uniform(0, period)
        speed = 50.0
        while time < seconds:
            if can_id == SPEED_ID:
                speed = min(200.0, max(0.0, speed + rng.uniform(-0.05, 0.05)))
                data = speed_data(speed)
            else:
                data = rng.randbytes(8)
            # Real messages are never perfectly on time, here up to 10 percent off.
            frames.append(Frame(time + rng.uniform(-0.1, 0.1) * period, can_id, data))
            time += period
    frames = [frame for frame in frames if 0 <= frame.time < seconds]
    return sorted(frames, key=lambda frame: frame.time)


def _merge(*parts: list[Frame]) -> list[Frame]:
    return sorted((frame for part in parts for frame in part), key=lambda frame: frame.time)


def flood(frames: list[Frame], start: float, end: float, rng: random.Random) -> list[Frame]:
    """ID 0 wins against every other message on a CAN bus, so sending it nonstop blocks the bus."""
    count = int((end - start) / 0.0005)
    return _merge(frames, [Frame(start + i * 0.0005, 0x000, bytes(8), True) for i in range(count)])


def fake_speed(frames: list[Frame], start: float, end: float, rng: random.Random) -> list[Frame]:
    """Sends a wrong speed in between the real messages."""
    count = int((end - start) / 0.02)
    return _merge(frames, [Frame(start + i * 0.02 + rng.uniform(0, 0.004), SPEED_ID, speed_data(0), True)
                           for i in range(count)])


def silence(frames: list[Frame], start: float, end: float, rng: random.Random) -> list[Frame]:
    """The control unit that sends the speed is switched off."""
    return [frame for frame in frames if not (frame.id == SPEED_ID and start <= frame.time < end)]


def takeover(frames: list[Frame], start: float, end: float, rng: random.Random) -> list[Frame]:
    """The real sender is switched off and the attacker sends in its place, with perfect timing."""
    return [Frame(frame.time, frame.id, frame.data[:2] + b"\x01" + bytes(5), True)
            if frame.id == SPEED_ID and start <= frame.time < end else frame
            for frame in frames]


ATTACKS = {"flood": flood, "fake speed": fake_speed, "silence": silence, "takeover": takeover}
