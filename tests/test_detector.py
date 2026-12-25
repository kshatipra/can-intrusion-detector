import random

import pytest

from detector import Alert, Detector
from traffic import ATTACKS, SPEED_ID, Frame, normal


@pytest.fixture(scope="module")
def detector():
    return Detector(normal(30, random.Random(5)))


def frames(can_id, times):
    return [Frame(time, can_id, b"") for time in times]


def test_learns_the_periods(detector):
    assert detector.periods[0x0C4] == pytest.approx(0.01, rel=0.02)
    assert detector.periods[0x520] == pytest.approx(1.0, rel=0.05)


def test_one_strange_gap_does_not_change_the_learned_period():
    assert Detector(frames(1, [0, 1, 2, 3, 50, 51, 52])).periods == {1: 1}


def test_needs_something_to_learn_from():
    with pytest.raises(ValueError):
        Detector([])


def test_no_alert_in_normal_traffic(detector):
    for seed in range(20):
        assert detector.run(normal(10, random.Random(seed))) == []


@pytest.mark.parametrize("attack, kind, can_id", [
    ("flood", "unknown ID", 0x000),
    ("fake speed", "too many", SPEED_ID),
    ("silence", "missing", SPEED_ID),
])
@pytest.mark.parametrize("seed", range(5))
def test_finds_the_attack(detector, attack, kind, can_id, seed):
    rng = random.Random(seed)
    first = detector.run(ATTACKS[attack](normal(6, rng), 3, 4, rng))[0]
    assert (first.kind, first.id) == (kind, can_id)
    assert 3 <= first.time < 3.3


def test_takeover_is_not_found(detector):
    """A known weakness. If this ever fails, the README has to be changed."""
    rng = random.Random(1)
    assert detector.run(ATTACKS["takeover"](normal(6, rng), 3, 4, rng)) == []


def test_a_single_early_message_is_fine():
    detector = Detector(frames(1, range(10)))
    assert detector.run(frames(1, [0, 1, 2, 2.1, 3, 4, 5])) == []


def test_the_same_alert_comes_once_per_second():
    detector = Detector(frames(1, [0, 0.1, 0.2, 0.3]))
    unknown = frames(9, [n / 100 for n in range(30)])
    assert detector.run(unknown) == [Alert(0.0, "unknown ID", 9)]


def test_empty_traffic(detector):
    assert detector.run([]) == []
