"""Is a CVE fixed in the Ubuntu package this server runs? (Ubuntu first; Debian is a follow-up.)

From the banner we work out the release and, where the banner shows it, the exact package version:
  "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13"  -> release 14.04, package version 1:6.6p1-2ubuntu2.13 (rebuilt from Ubuntu's own version list)
  "X-Powered-By: PHP/5.5.9-1ubuntu4.29"          -> exact too
  "Server: Apache/2.4.7 (Ubuntu)"                -> release 14.04, package version UNKNOWN (the banner has no package revision)

Verdicts (the rules agreed for this product):
  fixed                        installed >= the fixed version            -> drop, listed under "Resolved by Ubuntu"
  not_affected                 Ubuntu says the release is not affected   -> drop, listed under "Resolved by Ubuntu"
  vulnerable_fix_exists        installed < the fixed version             -> confirmed (update the package)
  esm_only                     the fix exists only for Ubuntu Pro (ESM)  -> confirmed when the banner has no "+esm"
  unfixed                      Ubuntu has no fix (needed, deferred, ignored: release ended) -> confirmed
  fix_exists_version_unknown   a fix exists but the package version is not visible -> stays "Needs checking" with the exact check command
  unknown                      no data / ambiguous / cannot compare      -> stays "Needs checking", never "probably fixed"
Nothing is decided from data that was never loaded or is older than 14 days. "Fixed" always means "fixed according to the version your server reports".
"""
import re
from dataclasses import dataclass, field
from datetime import date

from app.services import debversion, distro, distro_data, engine_eol

OSV_SOURCE = "Ubuntu security data"
TRACKER_SOURCE = "Ubuntu security tracker"
# Free security updates ended (standard support); later fixes exist only with Ubuntu Pro (ESM).
FREE_SUPPORT_ENDED = {"14.04": date(2019, 4, 25), "16.04": date(2021, 4, 30), "18.04": date(2023, 5, 31), "20.04": date(2025, 5, 31), "22.04": date(2027, 4, 30), "24.04": date(2029, 4, 30)}
ENDED_TEXT = {"14.04": "April 2019", "16.04": "April 2021", "18.04": "May 2023", "20.04": "May 2025"}
SSH_BANNER = re.compile(r"OpenSSH_[\w.]+\s+Ubuntu-(\d[\w.+~]*)")
PHP_BANNER = re.compile(r"PHP/[\d.]+-(\d[\w.+~]*ubuntu[\w.+~]*)", re.I)
FIXED_KINDS = ("fixed", "not_affected")
CONFIRM_KINDS = ("vulnerable_fix_exists", "esm_only", "unfixed")


@dataclass
class Detected:
    release: str
    package: str                 # Ubuntu SOURCE package
    binary: str                  # what to run `apt-cache policy` on
    installed: str | None        # exact package version when the banner shows it
    esm: bool = False
    revision: str | None = None


@dataclass
class Verdict:
    status: str
    release: str = ""
    package: str = ""
    installed: str | None = None
    fixed_in: str | None = None
    note: str = ""
    source: str = OSV_SOURCE
    pocket: str | None = None
    fixed_by_pro: bool = False

    def as_details(self) -> dict:
        return {"distro": "Ubuntu", "release": self.release, "package": self.package, "installed": self.installed, "status": self.status, "fixed_in": self.fixed_in,
                "note": self.note, "source": self.source, "pro_only": self.fixed_by_pro}


def ended_text(release: str, today: date | None = None) -> str:
    today = today or date.today()
    end = FREE_SUPPORT_ENDED.get(release)
    if end and today >= end and release in ENDED_TEXT:
        return f"Ubuntu {release} stopped receiving free security updates in {ENDED_TEXT[release]}. Fixes after that exist only with Ubuntu Pro (ESM)."
    return ""


# ---- detection ------------------------------------------------------------------------------------------------------------------------------

def reconstruct(db, release: str, package: str, revision: str) -> str | None:
    """The package version with epoch and upstream part, rebuilt from the versions Ubuntu lists for this release and package whose revision has the same base
    ("2ubuntu2.13" matches "1:6.6p1-2ubuntu2.10"). None when Ubuntu's data does not settle it."""
    from sqlalchemy import select
    from app.models.distro import DistroFix
    want = debversion.revision_base(revision)
    found = set()
    for version in db.scalars(select(DistroFix.fixed_version).where(DistroFix.distro == "ubuntu", DistroFix.release == release, DistroFix.package == package,
                                                                  DistroFix.fixed_version.is_not(None)).distinct()):
        try:
            epoch, upstream, rev = debversion.parse(version)
        except ValueError:
            continue
        if rev and debversion.revision_base(version) == want:
            found.add((epoch, upstream))
    if len(found) != 1:
        return None
    epoch, upstream = next(iter(found))
    return f"{epoch}:{upstream}-{revision}" if epoch else f"{upstream}-{revision}"


def detect(db, item, hints) -> Detected | None:
    """Release, source package and (when visible) exact package version for a software item found on an Ubuntu server. None when it cannot be told."""
    if item.family != "ubuntu" or item.ecosystem != "cpe" or not item.version:
        return None
    releases = {release for slug, release in engine_eol.release_for(item, hints) if slug == "ubuntu"}
    if len(releases) != 1:
        return None
    release = next(iter(releases))
    package = distro_data.source_package(item.key, release)
    if package is None:
        return None
    binary = distro.PACKAGES.get(item.key, package)
    text = item.context_text or ""
    revision = None
    if item.key == "openssh" and (m := SSH_BANNER.search(text)):
        revision = m.group(1)
    elif item.key == "php" and (m := PHP_BANNER.search(text + " " + str((item.headers or {}).get("x-powered-by", "")))):
        revision = m.group(1)
    installed = reconstruct(db, release, package, revision) if revision else None
    return Detected(release=release, package=package, binary=binary, installed=installed, esm=bool(revision and "+esm" in revision), revision=revision)


# ---- the decision ---------------------------------------------------------------------------------------------------------------------------

def _compare(installed: str, fixed: str) -> int | None:
    try:
        return debversion.compare(installed, fixed)
    except ValueError:
        return None


def _with_fix(det: Detected, fixed: str, source: str, *, pro: bool, pocket: str | None = None) -> Verdict:
    base = dict(release=det.release, package=det.package, installed=det.installed, fixed_in=fixed, source=source, pocket=pocket, fixed_by_pro=pro)
    if not det.installed:
        return Verdict("fix_exists_version_unknown", note="Your server does not show its exact package version.", **base)
    order = _compare(det.installed, fixed)
    if order is None:
        return Verdict("unknown", note="The package versions could not be compared.", **base)
    if order >= 0:
        return Verdict("fixed", note="Fixed in the package version your server reports.", **base)
    if pro and not det.esm:
        return Verdict("esm_only", note=f"Ubuntu fixed this only for Ubuntu Pro (ESM) subscribers, in {fixed}. The version your server reports has no +esm.", **base)
    return Verdict("vulnerable_fix_exists", note=f"Ubuntu fixed this in {fixed}; the version your server reports is older.", **base)


def decide(det: Detected, fixes, status, today: date | None = None) -> Verdict:
    """`fixes`: the DistroFix rows for this CVE, release and package; `status`: the cached per-CVE DistroStatus row or None."""
    base = dict(release=det.release, package=det.package, installed=det.installed)
    if any(f.ambiguous for f in fixes):
        return Verdict("unknown", note="Ubuntu lists several different fixed versions.", **base)
    normal = [f for f in fixes if not f.pro and f.fixed_version]
    pro = [f for f in fixes if f.pro and f.fixed_version]
    if normal:
        return _with_fix(det, normal[0].fixed_version, OSV_SOURCE, pro=False)
    if pro:
        return _with_fix(det, pro[0].fixed_version, OSV_SOURCE, pro=True)
    if status is None:
        return Verdict("unknown", note="Ubuntu's data has no entry for this CVE yet.", **base)
    kind = status.status
    if kind == "released" and status.fixed_version:
        return _with_fix(det, status.fixed_version, TRACKER_SOURCE, pro=False, pocket=status.pocket)
    if kind == "released-esm" and status.fixed_version:
        return _with_fix(det, status.fixed_version, TRACKER_SOURCE, pro=True, pocket=status.pocket)
    if kind in ("not-affected", "DNE"):
        return Verdict("not_affected", note=f"Ubuntu says {det.release} is not affected" + (f" ({status.note})." if status.note else "."), source=TRACKER_SOURCE, **base)
    if kind in ("needed", "deferred", "pending", "needs-triage", "ignored"):
        text = {"needed": "Ubuntu has not fixed this yet.", "deferred": "Ubuntu has deferred the fix.", "pending": "A fix is pending at Ubuntu.", "needs-triage": "Ubuntu has not assessed this yet.",
                "ignored": "Ubuntu will not fix this for this release" + (f" ({status.note})." if status.note else ".")}[kind]
        ended = ended_text(det.release, today)
        return Verdict("unfixed", note=text + (" " + ended if ended else ""), source=TRACKER_SOURCE, **base)
    return Verdict("unknown", note="Ubuntu's record does not say.", source=TRACKER_SOURCE, **base)


@dataclass
class Resolution:
    detected: Detected | None = None
    verdicts: dict = field(default_factory=dict)       # cve -> Verdict
    data: str = "ok"                                   # ok | unavailable (no fresh Ubuntu data) | not_ubuntu
    fallback_requests: int = 0
    fallback_failed: int = 0
    budget_exhausted: int = 0


def resolve_many(sessions, item, cves, hints, *, priority=None, budget: int = distro_data.FALLBACK_BUDGET, deadline: float | None = None, fetch=None, clock=None) -> Resolution:
    """Verdicts for these CVE ids of one software item. Blocking (database and at most `budget` one-per-second look-ups); run it off the event loop.
    `priority`: CVE ids to settle first when the budget cannot cover all (CISA-listed, then the highest scores)."""
    import time
    clock = clock or time.monotonic
    with sessions() as db:
        det = detect(db, item, hints)
        if det is None:
            return Resolution(data="not_ubuntu")
        if not distro_data.fresh(db):
            return Resolution(detected=det, data="unavailable")
        ids = list(dict.fromkeys(cves))
        fixes = distro_data.fixes_for(db, det.release, det.package, ids)
        cached = distro_data.statuses_for(db, det.release, det.package, ids)
        missing = [c for c in (priority or []) if c in ids and c not in fixes and c not in cached]
        missing += [c for c in ids if c not in fixes and c not in cached and c not in missing]
        out = Resolution(detected=det)
        for cve in missing:
            if out.fallback_requests >= budget or (deadline is not None and clock() > deadline):
                out.budget_exhausted += 1
                continue
            out.fallback_requests += 1
            row = distro_data.fetch_status(db, det.release, det.package, cve, fetch=fetch)
            if row is not None:
                cached[cve] = row
            else:
                out.fallback_failed += 1
        db.commit()
        out.verdicts = {cve: decide(det, fixes.get(cve, []), cached.get(cve)) for cve in ids}
        return out
