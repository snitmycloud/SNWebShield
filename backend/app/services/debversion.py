"""Debian / Ubuntu package version comparison (the dpkg algorithm), standard library only.

A version is [epoch:]upstream[-revision]. Examples: "1:6.6p1-2ubuntu2.13", "2.4.7-1ubuntu4.22+esm10".
Rules (from the Debian policy manual): compare the epoch as a number, then the upstream part, then the revision. Inside a part, alternate between a
non-digit run and a digit run: non-digit runs compare character by character with "~" before everything (even the end of the string), letters before
other characters; digit runs compare as numbers.
An invalid version raises ValueError: the caller treats that as "cannot compare", never as a pass.
"""
import re

_VALID = re.compile(r"^(?:(\d+):)?([0-9][A-Za-z0-9.+~:-]*?)(?:-([A-Za-z0-9.+~]+))?$")


def parse(version: str) -> tuple[int, str, str]:
    text = str(version or "").strip()
    match = _VALID.match(text)
    if not match or len(text) > 120 or text.endswith("-"):
        raise ValueError(f"not a Debian version: {text[:40]!r}")
    epoch, upstream, revision = match.groups()
    return int(epoch or 0), upstream, revision or ""


def _order(char: str) -> int:
    if char == "~":
        return -1
    if char.isalpha():
        return ord(char)
    return ord(char) + 256


def _compare_part(a: str, b: str) -> int:
    while a or b:
        i = 0
        while i < len(a) and not a[i].isdigit():
            i += 1
        j = 0
        while j < len(b) and not b[j].isdigit():
            j += 1
        left, right = a[:i], b[:j]
        for k in range(max(len(left), len(right))):
            x = _order(left[k]) if k < len(left) else 0
            y = _order(right[k]) if k < len(right) else 0
            if x != y:
                return -1 if x < y else 1
        a, b = a[i:], b[j:]
        i = 0
        while i < len(a) and a[i].isdigit():
            i += 1
        j = 0
        while j < len(b) and b[j].isdigit():
            j += 1
        x, y = int(a[:i] or 0), int(b[:j] or 0)
        if x != y:
            return -1 if x < y else 1
        a, b = a[i:], b[j:]
    return 0


def compare(a: str, b: str) -> int:
    """-1, 0 or 1 like dpkg --compare-versions. Raises ValueError for an invalid version."""
    (ea, ua, ra), (eb, ub, rb) = parse(a), parse(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _compare_part(ua, ub) or _compare_part(ra, rb)


def is_esm(version: str) -> bool:
    """Ubuntu Pro (ESM) package versions carry "+esm" in the revision."""
    return "+esm" in str(version or "")


def revision_base(version: str) -> str:
    """The revision without the trailing update number: "2ubuntu2.13" -> "2ubuntu2" (identifies the release a package belongs to)."""
    revision = parse(version)[2] if "-" in str(version) or ":" in str(version) else str(version)
    return re.sub(r"\.\d+(\+esm\d+)?$", "", revision)
