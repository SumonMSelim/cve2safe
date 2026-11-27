"""Tests for the human side of the confirmation code."""
from scripts.show_code import newest_pending


def test_newest_pending_ignores_used_and_older_proposals():
    items = [
        {"token": "CNF-00001-AAAA", "status": "PENDING", "created_ts": 100},
        {"token": "CNF-00002-BBBB", "status": "EXECUTED", "created_ts": 300},
        {"token": "CNF-00003-CCCC", "status": "PENDING", "created_ts": 200},
    ]
    assert newest_pending(items, since_ts=0)["token"] == "CNF-00003-CCCC"
    assert newest_pending(items, since_ts=250) is None
