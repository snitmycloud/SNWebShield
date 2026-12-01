"""Does an NVD vulnerability apply to THIS server, given the conditions NVD lists for it?

Many CVEs apply only in a specific setup: NVD writes them as an AND of "the software (in this version range)" and "running on / with" something
else (an operating system such as Alpine Linux or Windows, a library such as musl). We know little about the server from outside, but sometimes
enough to say a condition clearly does NOT hold (a banner says Ubuntu, so it is not Alpine; "Win32" means Windows, not Linux).

Result of `assess` for one CVE:
  applies      a listed setup has no unmet or unknown condition (or NVD lists none): keep the finding as before.
  conditional  every matching setup has a condition we cannot check: keep it under "Needs checking", labelled "Applies only in specific setups",
               with the conditions in plain words.
  dropped      every matching setup has a condition that clearly does not hold for this server: the finding is not shown.
  no_match     the version is in no listed setup (the caller falls back to its own range check).
Nothing here is ever "safe": unknown stays unknown. All NVD content is untrusted data: only fields are read.
"""
import re
from dataclasses import dataclass

from app.services import versions

LABEL = "Applies only in specific setups"
WINDOWS = re.compile(r"\bwin32\b|\bwin64\b|\bwindows\b|\(win", re.I)
GLIBC_FAMILIES = ("ubuntu", "debian", "rhel")   # the distributions we recognise all use the GNU C library and build OpenSSH with PAM

# NVD operating-system CPEs (vendor, product) -> a short name we can compare with what we detected.
DISTROS = {("canonical", "ubuntu_linux"): "ubuntu", ("debian", "debian_linux"): "debian", ("redhat", "enterprise_linux"): "rhel", ("centos", "centos"): "rhel",
           ("fedoraproject", "fedora"): "rhel", ("almalinux", "almalinux"): "rhel", ("rockylinux", "rocky_linux"): "rhel", ("alpinelinux", "alpine_linux"): "alpine",
           ("opensuse", "leap"): "suse", ("suse", "linux_enterprise_server"): "suse", ("freebsd", "freebsd"): "freebsd", ("openbsd", "openbsd"): "openbsd",
           ("netbsd", "netbsd"): "netbsd", ("apple", "mac_os_x"): "macos", ("apple", "macos"): "macos", ("oracle", "solaris"): "solaris"}
DISTRO_WORDS = {"ubuntu": "Ubuntu", "debian": "Debian", "rhel": "Red Hat / CentOS", "alpine": "Alpine Linux", "suse": "SUSE", "freebsd": "FreeBSD", "openbsd": "OpenBSD",
                "netbsd": "NetBSD", "macos": "macOS", "solaris": "Solaris"}


@dataclass(frozen=True)
class Facts:
    """What we could tell about the server from outside. None means unknown."""
    os: str | None = None        # "linux" | "windows"
    distro: str | None = None    # "ubuntu" | "debian" | "rhel"
    libc: str | None = None      # "glibc" | "musl"


def facts_for(family: str | None, context: str = "") -> Facts:
    """From the distribution family found in the banner (distro.detect_family) and the banner text itself."""
    if family in GLIBC_FAMILIES:
        return Facts(os="linux", distro=family, libc="glibc")
    if WINDOWS.search(context or ""):
        return Facts(os="windows")
    return Facts()


def distro_of(vendor: str, product: str) -> str | None:
    """The short distribution name for an NVD operating-system CPE. Vendors list many product variants (Red Hat Enterprise Linux Desktop, Server, EUS...)."""
    if (vendor, product) in DISTROS:
        return DISTROS[(vendor, product)]
    if vendor == "redhat" and (product.startswith("enterprise_linux") or product.startswith("rhel")):
        return "rhel"
    if vendor in ("suse", "opensuse") and (product.startswith("linux_enterprise") or product in ("leap", "opensuse")):
        return "suse"
    if vendor == "canonical" and product.startswith("ubuntu"):
        return "ubuntu"
    if vendor == "debian" and product.startswith("debian"):
        return "debian"
    return None


def _cpe(criteria: str) -> dict | None:
    parts = str(criteria or "").split(":")
    if len(parts) < 7 or parts[0] != "cpe":
        return None
    return {"part": parts[2], "vendor": parts[3], "product": parts[4], "version": parts[5], "update": parts[6]}


def _pretty(text: str) -> str:
    return text.replace("_", " ").replace("-", " ").strip().title()


def _match_state(match: dict, facts: Facts) -> tuple[str, str]:
    """('yes' | 'no' | 'unknown', plain words) for one cpeMatch of a condition node."""
    cpe = _cpe(match.get("criteria"))
    if cpe is None:
        return "unknown", "another component or setting"
    part, vendor, product = cpe["part"], cpe["vendor"], cpe["product"]
    if part == "o":
        distro = distro_of(vendor, product)
        if distro is not None:
            words = f"the server runs {DISTRO_WORDS[distro]}"
            if facts.distro is None:
                return ("no", words) if facts.os == "windows" else ("unknown", words)
            # the same distribution: we cannot see its release, so a release range stays unknown
            return ("unknown", words) if facts.distro == distro else ("no", words)
        if vendor == "linux" and product == "linux_kernel":
            return ("unknown", "the server runs Linux") if facts.os is None else (("yes" if facts.os == "linux" else "no"), "the server runs Linux")
        if vendor == "microsoft" and product.startswith("windows"):
            return ("unknown", "the server runs Windows") if facts.os is None else (("yes" if facts.os == "windows" else "no"), "the server runs Windows")
        return "unknown", f"the server runs {_pretty(vendor)} {_pretty(product)}"
    if part == "a" and (vendor, product) in (("musl-libc", "musl"), ("musl", "musl")):
        words = "the server uses the musl C library (as Alpine Linux does)"
        return ("unknown", words) if facts.libc is None else (("yes" if facts.libc == "musl" else "no"), words)
    return "unknown", f"it also uses {_pretty(vendor)} {_pretty(product)}"


def _node_state(node: dict, facts: Facts) -> tuple[str, list[str]]:
    states, words = [], []
    for match in node.get("matches", []):
        state, text = _match_state(match, facts)
        states.append(state)
        if text not in words:
            words.append(text)
    if not states:
        return "unknown", ["another component or setting"]
    operator_and = node.get("operator") == "AND"
    if operator_and:
        result = "no" if "no" in states else "yes" if all(s == "yes" for s in states) else "unknown"
    else:
        result = "yes" if "yes" in states else "no" if all(s == "no" for s in states) else "unknown"
    if node.get("negate"):
        result = {"yes": "no", "no": "yes"}.get(result, "unknown")
    return result, words


def configs_from_nvd(configurations, vendor: str, product: str) -> list[dict]:
    """Our product's setups from an NVD `configurations` list: [{"ranges": [...], "nodes": [condition nodes]}]. Only setups that list the product as vulnerable."""
    out = []
    for config in configurations or []:
        nodes = config.get("nodes") or []
        ranges, conditions = [], []
        for node in nodes:
            ours = [m for m in node.get("cpeMatch") or [] if m.get("vulnerable") and (_cpe(m.get("criteria")) or {}).get("vendor") == vendor
                    and (_cpe(m.get("criteria")) or {}).get("product") == product]
            if ours:
                for match in ours:
                    cpe = _cpe(match["criteria"])
                    entry = {k: match.get(v) for k, v in (("start_including", "versionStartIncluding"), ("start_excluding", "versionStartExcluding"),
                                                          ("end_including", "versionEndIncluding"), ("end_excluding", "versionEndExcluding"))}
                    if cpe["version"] not in ("*", "-"):
                        entry["exact"] = cpe["version"] + (cpe["update"] if cpe["update"] not in ("*", "-") else "")
                    ranges.append(entry)
            elif config.get("operator") == "AND" and len(nodes) > 1:
                conditions.append({"operator": node.get("operator") or "OR", "negate": bool(node.get("negate")),
                                   "matches": [{"criteria": m.get("criteria"), "vulnerable": bool(m.get("vulnerable"))} for m in (node.get("cpeMatch") or [])][:40]})
        if ranges:
            out.append({"ranges": ranges, "nodes": conditions})
    return out


def _includes(version: str | None, ranges: list[dict]) -> bool | None:
    result = False
    for rng in ranges:
        if rng.get("exact"):
            answer = versions.compare(version, rng["exact"])
            answer = None if answer is None else answer == 0
        else:
            answer = versions.in_range(version, start_including=rng.get("start_including"), start_excluding=rng.get("start_excluding"),
                                       end_including=rng.get("end_including"), end_excluding=rng.get("end_excluding"))
        if answer is True:
            return True
        if answer is None:
            result = None
    return result


def assess(advisory: dict, version: str | None, facts: Facts) -> dict:
    """{"status": applies | conditional | dropped | no_match, "conditions": [plain words], "dropped_because": [plain words]}."""
    configs = advisory.get("configs")
    if configs is None:   # an advisory cached before conditions were kept (or from OSV): the old "needs another component" flag only
        return {"status": "conditional" if advisory.get("and_config") else "no_match", "conditions": [], "dropped_because": [], "legacy": True}
    kept, unknown_words, dropped_words, matched = False, [], [], 0
    for config in configs:
        if _includes(version, config.get("ranges", [])) is not True:
            continue
        matched += 1
        states, unknown_here, dropped_here = [], [], []
        for node in config.get("nodes", []):
            state, words = _node_state(node, facts)
            states.append(state)
            target = dropped_here if state == "no" else unknown_here if state == "unknown" else None
            if target is not None:
                target += [w for w in words if w not in target]
        if "no" in states:   # this setup cannot be the server's
            dropped_words += [w for w in dropped_here if w not in dropped_words]
            continue
        if "unknown" not in states:
            kept = True   # no condition, or every condition holds
        else:
            unknown_words += [w for w in unknown_here if w not in unknown_words]
    if matched == 0:
        return {"status": "no_match", "conditions": [], "dropped_because": []}
    if kept:
        return {"status": "applies", "conditions": [], "dropped_because": []}
    if unknown_words:
        return {"status": "conditional", "conditions": unknown_words, "dropped_because": dropped_words}
    return {"status": "dropped", "conditions": [], "dropped_because": dropped_words}


def conditions_text(words: list[str]) -> str:
    """"It applies only if the server runs Alpine Linux and uses the musl C library." """
    if not words:
        return "It applies only together with another component or setting, which we cannot see."
    return "It applies only if " + " and ".join(words) + ". We cannot see this from outside."
