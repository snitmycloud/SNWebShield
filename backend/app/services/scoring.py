"""Security score and grade (spec section 7). Weights, caps and grade limits live in settings.

Model (updated 3 Dec 2026):
  * ONE PROBLEM PER ACTION: "update OpenSSH" is one problem however many CVEs, ports or end-of-life notices it covers; a header missing on two ports is one
    problem. Its severity is the worst inside it.
  * DIMINISHING POINTS: the first problem of a severity costs its weight, each further one half the previous (so a severity never costs more than twice its weight).
  * CAPPED BY THE WORST: one Critical caps the score at 59, High at 74, Medium at 89; each further one of that severity lowers the cap by 5 (floors 40, 60, 75).
Only OPEN, CONFIRMED problems the owner controls count. "Needs checking", Info, host-managed ("Ask your hosting provider"), fixed and accepted findings do not.
A score from a scan that did not finish is marked `incomplete`: it can only be too good, never too bad.
"""
from app.core.config import settings

SEVERITIES = ("critical", "high", "medium", "low")
MODEL = 2      # stored with each scan; a scan without it was scored with the old model
MODEL_NOTE = "Scoring updated 3 Dec 2026: older scans are shown with the new model."
CATEGORIES = (("software", "Software updates"), ("services", "Exposed services"), ("web", "Web settings"), ("wordpress", "WordPress"))


def weights() -> dict:
    return {"critical": settings.score_weight_critical, "high": settings.score_weight_high,
            "medium": settings.score_weight_medium, "low": settings.score_weight_low}


def caps() -> dict:
    return {"critical": settings.score_cap_critical, "high": settings.score_cap_high, "medium": settings.score_cap_medium, "low": 100}


def floors() -> dict:
    return {"critical": settings.score_floor_critical, "high": settings.score_floor_high, "medium": settings.score_floor_medium}


def cap_for(severities) -> int:
    """The best score possible: set by the worst open severity, lower for each further problem of it (fixing one always raises it, above the floor)."""
    worst = next((level for level in SEVERITIES if level in severities), None)
    if worst in (None, "low"):
        return 100
    more = sum(1 for s in severities if s == worst) - 1
    return max(floors()[worst], caps()[worst] - settings.score_cap_step * more)


def grade_for(score: int) -> str:
    for letter, limit in (("A", settings.grade_a_min), ("B", settings.grade_b_min), ("C", settings.grade_c_min), ("D", settings.grade_d_min)):
        if score >= limit:
            return letter
    return "F"


def not_scored(result: dict | None) -> str | None:
    """Why this scan gives NO score, or None. A scan that never saw the website (a maintenance, login, block or error page, or nothing answering) has few findings
    for the wrong reason: any number would read as a clean report."""
    steps = (result or {}).get("steps") or {}
    for name in ("page", "ports"):
        step = steps.get(name) or {}
        if step.get("state") == "could_not_check":
            return step.get("reason") or "not_seen"
    return None


def _field(item, name):
    return item.get(name) if isinstance(item, dict) else getattr(item, name, None)


def eol_name(check_id: str) -> str:
    """"eol:product:mysql-5.7" -> "mysql"; "eol:distro:ubuntu-14.04" -> "ubuntu"."""
    return check_id.split(":", 2)[-1].rsplit("-", 1)[0].lower()


def problem_key(item) -> str:
    """The one action that would fix this finding."""
    check = str(_field(item, "check_id") or "")
    if not check:
        return ""          # nothing says what it is: its own problem
    if check.startswith("cve-group:"):
        return f"update:{check.split(':', 1)[1].lower()}"
    if check.startswith(("cve:", "cve-more:")):
        words = str(_field(item, "you_have") or _field(item, "title") or "").split()
        return f"update:{words[0].lower()}" if words else check
    if check.startswith("eol:"):
        return f"update:{eol_name(check)}"
    if check.startswith("wp-core:"):
        return "update:wordpress"
    return check


def category(key: str) -> str:
    if key == "update:wordpress" or key.startswith("wp-"):
        return "wordpress"
    if key.startswith("update:"):
        return "software"
    return "services" if key.startswith("port:") else "web"


def score_of(severities) -> tuple[int, int]:
    """(score, penalty) for a list of problem severities."""
    penalty = 0.0
    for level in SEVERITIES:
        count = sum(1 for s in severities if s == level)
        if count:
            penalty += weights()[level] * (1 - settings.score_diminish ** count) / (1 - settings.score_diminish)
    return max(0, min(cap_for(severities), int(round(100 - penalty)))), int(round(penalty))


def _category_status(key: str, steps: dict) -> str:
    """What a category with no problems may claim: "checked", "not_applicable" or "not_checked". Never "nothing found" for something we did not look at."""
    state = lambda name: (steps.get(name) or {}).get("state")
    page_failed = state("page") in ("could_not_check", "stopped", "skipped")
    if key == "wordpress":
        if state("wordpress") == "not_applicable":
            return "not_checked" if page_failed else "not_applicable"
        return "checked" if state("wordpress") == "ok" else "not_checked"
    if key == "software":
        step = steps.get("vulnerabilities") or {}
        return "checked" if step.get("state") == "ok" and step.get("checked", 1) else "not_checked"
    if key == "services":
        return "checked" if state("ports") in (None, "ok") else "not_checked"
    if state("page") == "not_applicable":
        return "not_applicable"
    return "not_checked" if page_failed or state("configuration") != "ok" else "checked"


def apply_coverage(summary: dict, result: dict | None) -> dict:
    """Mark each category with what the scan really looked at. Only a checked category (or one with problems) keeps a grade."""
    steps = (result or {}).get("steps") or {}
    if not steps:
        return summary
    for category_ in summary.get("categories") or []:
        status = "checked" if category_["problems"] else _category_status(category_["key"], steps)
        category_["status"] = status
        if status != "checked":
            category_.update(score=None, grade=None)
    return summary


def summarize(findings, *, incomplete: bool = False, excluded=lambda item: False) -> dict:
    """`findings`: objects or dicts with severity, confidence, group, and (for grouping) check_id, title, you_have. Returns score, grade and the counts."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    needs_checking = 0
    set_aside = 0   # fixed or accepted: still listed, not counted
    problems: dict[str, str] = {}
    host = []      # (severity, confirmed)
    for number, item in enumerate(findings):
        if excluded(item):
            set_aside += 1
            continue
        severity, confidence = _field(item, "severity"), _field(item, "confidence")
        if _field(item, "group") == "host":
            if severity != "info":
                host.append((severity, confidence == "confirmed"))      # on the list for the provider, with its severity, never scored
            continue
        if confidence != "confirmed":
            needs_checking += 1
        elif severity in counts:
            counts[severity] += 1
            if severity in SEVERITIES:
                key = problem_key(item) or f"item:{number}"
                if key not in problems or SEVERITIES.index(severity) < SEVERITIES.index(problems[key]):
                    problems[key] = severity
    score, penalty = score_of(list(problems.values()))
    categories = []
    for key, label in CATEGORIES:
        inside = [severity for problem, severity in problems.items() if category(problem) == key]
        part = score_of(inside)[0]
        categories.append({"key": key, "label": label, "score": part, "grade": grade_for(part), "problems": len(inside)})
    sure = [severity for severity, confirmed in host if confirmed]
    hosting = {"count": len(host), "worst": min((s for s, _ in host), key=SEVERITIES.index) if host else None, "confirmed": len(sure),
               "worst_confirmed": min(sure, key=SEVERITIES.index) if sure else None, "may_apply": len(host) - len(sure)}
    return {"score": score, "grade": grade_for(score), "counts": counts, "needs_checking": needs_checking,
            "confirmed": sum(counts[k] for k in SEVERITIES), "incomplete": bool(incomplete), "set_aside": set_aside, "weights": weights(), "caps": caps(),
            "penalty": penalty, "problems": {"total": len(problems), **{level: sum(1 for s in problems.values() if s == level) for level in SEVERITIES}},
            "categories": categories, "host": hosting, "cap_step": settings.score_cap_step, "floors": floors()}
