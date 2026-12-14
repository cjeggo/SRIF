"""Run: python -m tests.test_remai"""
from datetime import date

from app.remai import check

TODAY = date(2026, 12, 14)
TEXT = "Ubuntu security notices USN-9001-1 libc6 vulnerability. Published 2 November 2026. Fixed in 2.39-0ubuntu8.9 for Noble."


def ans(**kw):
    return {"date_text": "2 November 2026", "date": "2026-11-02", "quote": "Published 2 November 2026", **kw}


def test_a_quoted_and_consistent_date_is_accepted():
    assert check(ans(), TEXT, TODAY) == date(2026, 11, 2)


def test_every_way_a_model_can_be_wrong_is_rejected():
    assert check(ans(quote="Published 3 November 2026", date_text="3 November 2026", date="2026-11-03"), TEXT, TODAY) is None  # quote not on the page
    assert check(ans(date="2026-11-03"), TEXT, TODAY) is None  # ISO date disagrees with the written date
    assert check(ans(date_text="1 November 2026"), TEXT, TODAY) is None  # date not inside the quote
    assert check({"date": None}, TEXT, TODAY) is None  # model says it cannot tell
    assert check(ans(), TEXT, date(2026, 10, 1)) is None  # a date in the future


if __name__ == "__main__":
    test_a_quoted_and_consistent_date_is_accepted()
    test_every_way_a_model_can_be_wrong_is_rejected()
    print("ok")
