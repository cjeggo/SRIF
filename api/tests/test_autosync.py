from datetime import datetime, timedelta, timezone

from app.autosync import MIN_GAP, current_slot, pick, slot_offsets

H = timedelta(hours=1)
D = lambda *a: datetime(2026, 12, 12, *a, tzinfo=timezone.utc)
OLD = D(0) - timedelta(days=3)


def test_slots_spread_and_never_closer_than_min_gap():
    assert slot_offsets([3, 1], 6 * H) == {1: timedelta(0), 3: 3 * H}
    o = slot_offsets(list(range(100)), 6 * H)  # 100 apps in 6h would be 3.6 min apart: held to the minimum gap
    assert o[1] - o[0] == MIN_GAP


def test_current_slot_today_or_yesterday():
    assert current_slot(3 * H, 1, D(5)) == D(4)
    assert current_slot(3 * H, 1, D(3)) == D(4) - timedelta(days=1)  # today's slot has not begun


def test_pick_one_at_a_time_in_slot_order():
    ids, win = [1, 2], 6 * H
    assert pick(ids, {1: OLD, 2: OLD}, {}, None, D(2), 1, win) == 2  # both owed: app 2 for yesterday's 04:00 slot, app 1 for today's 01:00; the older debt goes first
    assert pick(ids, {1: OLD, 2: D(0, 30)}, {}, None, D(2), 1, win) == 1  # app 2 is up to date (it ran after yesterday's slot)
    assert pick(ids, {1: D(1, 5), 2: OLD}, {}, None, D(2), 1, win) == 2  # app 1 done today; app 2 is still owed yesterday's
    assert pick(ids, {1: D(1, 5), 2: D(0, 30)}, {}, None, D(2), 1, win) is None  # nothing due
    assert pick(ids, {1: D(1, 5), 2: D(4, 5)}, {}, None, D(5), 1, win) is None  # both done today
    assert pick(ids, {1: OLD}, {}, D(1, 55), D(2), 1, win) is None  # another sync ran less than MIN_GAP ago
    assert pick([1], {1: OLD}, {1: D(1, 40)}, None, D(2), 1, win) is None  # failed 20 minutes ago: retry waits an hour
    assert pick([1], {1: OLD}, {1: D(0, 40)}, None, D(2), 1, win) == 1


if __name__ == "__main__":
    test_slots_spread_and_never_closer_than_min_gap(); test_current_slot_today_or_yesterday(); test_pick_one_at_a_time_in_slot_order(); print("ok")
