"""WordPress plugin, theme and core version comparison (PHP `version_compare` style, as the WordPress world uses it) and range matching.

Order of the parts: any unknown text < dev < alpha (a) < beta (b) < RC (rc) < a release number < pl (p). Numbers compare as numbers, separators are . - _ + and the
change between digits and letters. A missing part counts as 0 (so 1.0 equals 1.0.0, and 1.0 is later than 1.0-beta). Anything that holds no digit at all is not a version: `ValueError`, and the caller treats the version as unknown.
"""
import re

_SPECIAL = {"dev": -4, "alpha": -3, "a": -3, "beta": -2, "b": -2, "rc": -1, "c": -1, "#": 0, "pl": 1, "p": 1}
_TOKEN = re.compile(r"\d+|[A-Za-z]+")


def _parts(version: str) -> list:
    text = re.sub(r"^[vV]\.?(?=\d)", "", str(version).strip())      # real feed bounds are sometimes written "v10.2.2" or "v.1.1"
    tokens = _TOKEN.findall(text)
    if not tokens or not any(t.isdigit() for t in tokens) or len(text) > 60:
        raise ValueError(f"not a version: {version!r}")
    return [int(t) if t.isdigit() else _SPECIAL.get(t.lower(), -5) for t in tokens]


def compare(a: str, b: str) -> int:
    """-1, 0 or 1. Words map to small negative numbers (see _SPECIAL), so one numeric comparison part by part is enough; a missing part is 0."""
    pa, pb = _parts(a), _parts(b)
    for i in range(max(len(pa), len(pb))):
        x = pa[i] if i < len(pa) else 0
        y = pb[i] if i < len(pb) else 0
        if x != y:
            return -1 if x < y else 1
    return 0


def in_range(version: str, ranges: list[dict]) -> bool | None:
    """True when the version is inside at least one affected range, False when inside none, None when it cannot be told (an unreadable version or bound).
    A range is {"from": "*" or version, "from_inclusive": bool, "to": "*" or version, "to_inclusive": bool}."""
    try:
        _parts(version)
    except ValueError:
        return None
    unreadable = False
    for r in ranges:
        try:
            low_ok = r["from"] == "*" or (compare(version, r["from"]) >= 0 if r.get("from_inclusive", True) else compare(version, r["from"]) > 0)
            high_ok = r["to"] == "*" or (compare(version, r["to"]) <= 0 if r.get("to_inclusive", True) else compare(version, r["to"]) < 0)
        except (ValueError, KeyError):
            unreadable = True
            continue
        if low_ok and high_ok:
            return True
    return None if unreadable else False
