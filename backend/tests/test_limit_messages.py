"""Every limit answers in one shape, with the next available time, and offers an upgrade only where one helps."""
from datetime import datetime

import pytest

from app.services import limits, plans

FIELDS = {"code", "limit", "used", "next", "available_at", "upgrade", "hint", "message"}


def test_the_shape_and_the_utc_sentence():
    until = datetime.fromisoformat("2026-12-06T00:00:00+00:00")
    error = limits.refused(429, "x_limit", limits.info("x", "Used up.", next="Next x", available_at=until, upgrade=True))
    assert set(error.detail) == FIELDS and error.status_code == 429
    assert error.detail["message"] == "Used up. Next x available at 06 Dec 00:00 UTC. Upgrade for more."
    assert int(error.headers["Retry-After"]) >= 1
    forever = limits.refused(402, "y", limits.info("y", "Not in your plan."))
    assert forever.headers is None and forever.detail["available_at"] is None and forever.detail["message"] == "Not in your plan."


def test_daily_limits_reset_at_the_next_midnight_utc():
    assert limits.next_utc_day(datetime.fromisoformat("2026-12-05T23:59:59+00:00")).isoformat() == "2026-12-06T00:00:00+00:00"


@pytest.mark.parametrize("key", ["max_websites", "manual_scans_per_day", "rechecks_per_day"])
def test_upgrade_is_offered_below_the_top_plan_only(key):
    assert limits.upgrade_helps(plans.get("free"), key) and limits.upgrade_helps(plans.get("pro"), key)
    assert not limits.upgrade_helps(plans.get("business"), key)


def test_a_website_limit_on_the_top_plan_does_not_say_upgrade():
    error = plans.limit_reached(plans.get("business"), "websites", 100)
    assert error.detail["upgrade"] is False and "Upgrade" not in error.detail["message"]
    assert error.detail["max"] == 100 and error.detail["code"] == "plan_limit"
