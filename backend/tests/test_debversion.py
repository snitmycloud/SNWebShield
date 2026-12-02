"""The dpkg version comparison: known orderings from the Debian policy manual and real Ubuntu package versions."""
import pytest

from app.services import debversion as dv


@pytest.mark.parametrize("a,b,expected", [
    ("1.0", "1.0", 0), ("1.0", "1.1", -1), ("1.10", "1.9", 1), ("1.0-1", "1.0-2", -1), ("1.0-1", "1.0", 1),
    ("1:1.0", "2.0", 1), ("0:1.0", "1.0", 0), ("1.0~rc1", "1.0", -1), ("1.0~rc1", "1.0~rc2", -1), ("1.0~~", "1.0~", -1), ("1.0~", "1.0", -1),
    ("1.0a", "1.0", 1), ("1.0+b1", "1.0", 1), ("1.0-1+b1", "1.0-1", 1), ("1.0-1", "1.0-1+deb9u1", -1),
    # real Ubuntu 14.04 package versions
    ("1:6.6p1-2ubuntu2.13", "1:6.6p1-2ubuntu2.11", 1), ("1:6.6p1-2ubuntu2.10", "1:6.6p1-2ubuntu2.11", -1), ("1:6.6p1-2ubuntu2.13", "1:6.6p1-2ubuntu2.13", 0),
    ("1:6.6p1-2ubuntu2.13", "1:6.6p1-2ubuntu2.13+esm1", -1), ("2.4.7-1ubuntu4.22", "2.4.7-1ubuntu4.22+esm10", -1), ("2.4.7-1ubuntu4.22+esm2", "2.4.7-1ubuntu4.22+esm10", -1),
    ("2.4.7-1ubuntu4.9", "2.4.7-1ubuntu4.16", -1), ("2.4.7-1ubuntu4.16", "2.4.7-1ubuntu4.9", 1), ("2.4.7-1ubuntu4", "2.4.7-1ubuntu4.1", -1),
    ("2.4.18-2ubuntu3.17+esm3", "2.4.7-1ubuntu4.22", 1), ("5.5.9+dfsg-1ubuntu4.29", "5.5.9+dfsg-1ubuntu4.5", 1), ("1:6.6p1-2ubuntu2", "1:6.6p1-2ubuntu2.1", -1),
    ("7.2p2-4ubuntu2.10", "7.2p2-4ubuntu2.2", 1), ("1:7.2p2-4", "7.2p2-4", 1),
])
def test_the_order_matches_dpkg(a, b, expected):
    assert dv.compare(a, b) == expected
    assert dv.compare(b, a) == -expected


def test_the_order_is_a_proper_total_order_on_a_set_of_real_versions():
    versions = ["2.4.7-1ubuntu4", "2.4.7-1ubuntu4.1", "2.4.7-1ubuntu4.9", "2.4.7-1ubuntu4.16", "2.4.7-1ubuntu4.22", "2.4.7-1ubuntu4.22+esm1", "2.4.7-1ubuntu4.22+esm10", "2.4.7-1ubuntu4.22+esm20"]
    import itertools
    import random
    shuffled = versions[:]
    random.Random(7).shuffle(shuffled)
    import functools
    assert sorted(shuffled, key=functools.cmp_to_key(dv.compare)) == versions
    for a, b, c in itertools.combinations(versions, 3):
        assert dv.compare(a, b) < 0 and dv.compare(b, c) < 0 and dv.compare(a, c) < 0


@pytest.mark.parametrize("bad", ["", None, "abc", "1.0 beta", "v1.0", "-1", "1.0-", ":1.0", "x" * 200, "1.0;rm -rf"])
def test_invalid_versions_raise_instead_of_comparing(bad):
    with pytest.raises(ValueError):
        dv.compare(bad, "1.0")
    with pytest.raises(ValueError):
        dv.compare("1.0", bad)


def test_parts_esm_and_revision_base():
    assert dv.parse("1:6.6p1-2ubuntu2.13") == (1, "6.6p1", "2ubuntu2.13")
    assert dv.parse("2.4.7") == (0, "2.4.7", "")
    assert dv.parse("1.0-1-2") == (0, "1.0-1", "2")           # the revision is after the LAST hyphen
    assert dv.is_esm("2.4.7-1ubuntu4.22+esm10") and not dv.is_esm("2.4.7-1ubuntu4.22")
    assert dv.revision_base("1:6.6p1-2ubuntu2.13") == "2ubuntu2" and dv.revision_base("2ubuntu2.13") == "2ubuntu2" and dv.revision_base("1ubuntu4.22+esm10") == "1ubuntu4"
