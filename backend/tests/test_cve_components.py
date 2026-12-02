"""Which part of a product a CVE is about (client tool / needs a feature / not applicable) and the grouped finding for unpatched CVEs. The rule file is data/cve_components.json."""
import copy
import json

import pytest

from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.intel import IntelStatus, KevEntry
from app.services import cve_components as cc, scoring
from test_distro_match import fix, nvd, run_engine, seed

# The nine OpenSSH CVEs the stored scanme.nmap.org scan (Ubuntu 14.04, OpenSSH 6.6.1p1) has fixed only for Ubuntu Pro, with NVD's own descriptions.
SCANME = {
    "CVE-2023-38408": ("client", 9.8, "The PKCS#11 feature in ssh-agent in OpenSSH before 9.3p2 has an insufficiently trustworthy search path, leading to remote code execution if an agent is forwarded to an attacker-controlled system."),
    "CVE-2026-35385": ("client", 8.1, "In OpenSSH before 10.3, a file downloaded by scp may be installed setuid or setgid, an outcome contrary to some users' expectations, if the download is performed as root with -O (legacy scp protocol) and without -p (preserve mode)."),
    "CVE-2026-59995": ("client", 5.4, "sftp in OpenSSH before 10.4 does not properly constrain the location of downloaded files when \"sftp server:/path .\" is used with an attacker-controlled server."),
    "CVE-2026-73282": ("client", 4.8, "In ssh in OpenSSH before 10.5, a use-after-free for realloc data can occur if a certain pair of remote-forwarding operations are concurrent."),
    "CVE-2026-60000": ("configured", 7.5, "sshd in OpenSSH before 10.4 allows remote attackers to cause a denial of service (resource consumption from excessive authentication attempts) because MaxAuthTries was mishandled for GSSAPIAuthentication."),
    "CVE-2026-35414": ("configured", 8.1, "OpenSSH before 10.3 mishandles the authorized_keys principals option in uncommon scenarios involving a principals list in conjunction with a Certificate Authority that makes certain use of comma characters."),
    "CVE-2026-35387": ("configured", 6.5, "OpenSSH before 10.3 can use unintended ECDSA algorithms. Listing of any ECDSA algorithm in PubkeyAcceptedAlgorithms or HostbasedAcceptedAlgorithms is misinterpreted to mean all ECDSA algorithms."),
    "CVE-2026-59997": ("configured", 5.4, "internal-sftp in sshd in OpenSSH before 10.4 recognizes only the first 9 command-line arguments, which can be important if a later command-line argument would have helped to ensure the intended security properties of an SFTP connection."),
    "CVE-2026-59998": ("not_applicable", 6.5, "sshd in OpenSSH before 10.4 has an undocumented security-relevant behavior: GSSAPIStrictAcceptorCheck has no value if the server is in Windows Active Directory."),
}
NO_OVERRIDES = {"labels": json.load(open(cc.RULES_PATH, encoding="utf-8"))["labels"], "overrides": [], "keyword_rules": json.load(open(cc.RULES_PATH, encoding="utf-8"))["keyword_rules"]}


def with_text(cve, score, text):
    record = copy.deepcopy(nvd(cve, score))
    record["cve"]["descriptions"] = [{"lang": "en", "value": text}]
    return record


def seed_scanme(extra=()):
    rows = [fix(cve, "1:6.6p1-2ubuntu2.13+esm4", pro=True) for cve in SCANME]
    seed(fix("CVE-2016-10009", "1:6.6p1-2ubuntu2.10"), *rows, *extra)      # the first one only helps rebuild the installed package version


# ---- the rule file ---------------------------------------------------------------------------------------------------------------------------

def test_the_shipped_rule_file_is_valid_and_every_override_has_a_reason_a_review_date_and_the_feature():
    data = cc.load()
    assert not data.get("broken") and len(data["overrides"]) == 9
    for row in data["overrides"]:
        assert row["reason"] and row["reviewed"] and (row["feature"] or row["component"] == "not_applicable")


def test_keyword_rules_can_never_drop_or_hide_a_cve():
    data = json.load(open(cc.RULES_PATH, encoding="utf-8"))
    assert {r["component"] for r in data["keyword_rules"]} <= {"client", "configured"}
    bad = copy.deepcopy(data)
    bad["keyword_rules"].append({"id": "sneaky", "product": "openssh", "component": "not_applicable", "feature": "x", "patterns": ["anything"]})
    with pytest.raises(cc.RulesError):
        cc.validate(bad)
    bad = copy.deepcopy(data)
    bad["keyword_rules"][0]["component"] = "server_default"
    with pytest.raises(cc.RulesError):
        cc.validate(bad)


def test_a_pattern_with_a_control_character_is_refused():
    bad = json.load(open(cc.RULES_PATH, encoding="utf-8"))
    bad["keyword_rules"][0]["patterns"] = [chr(8) + "ssh-agent" + chr(8)]       # what a single backslash-b in the JSON file turns into
    with pytest.raises(cc.RulesError):
        cc.validate(bad)


def test_an_override_without_a_reason_or_a_feature_is_refused_and_a_broken_file_means_no_rules(tmp_path):
    data = json.load(open(cc.RULES_PATH, encoding="utf-8"))
    for change in ({"reason": ""}, {"reviewed": ""}, {"feature": ""}, {"cve": "not-a-cve"}, {"component": "hidden"}):
        bad = copy.deepcopy(data)
        bad["overrides"][0].update(change)
        with pytest.raises(cc.RulesError):
            cc.validate(bad)
    broken = tmp_path / "rules.json"
    broken.write_text("{ not json", encoding="utf-8")
    loaded = cc.load(broken)
    assert loaded["overrides"] == [] and loaded["keyword_rules"] == [] and loaded["broken"]
    assert cc.classify("CVE-2023-38408", "ssh-agent", "openssh", rules=loaded) is None      # no rules: nothing is moved, nothing is dropped


# ---- classification: the nine real CVEs ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("cve", sorted(SCANME))
def test_the_nine_scanme_cves_are_classified_as_reviewed_and_the_decision_keeps_its_reason(cve):
    expected, _, text = SCANME[cve]
    decision = cc.classify(cve, text, "openssh")
    assert decision.component == expected and decision.source == "override" and decision.reason
    assert decision.label == cc.load()["labels"][expected]


@pytest.mark.parametrize("cve", [c for c in sorted(SCANME) if SCANME[c][0] != "not_applicable"])
def test_without_the_reviewed_overrides_the_keyword_rules_reach_the_same_answer_from_the_nvd_text_and_store_the_matching_text(cve):
    expected, _, text = SCANME[cve]
    decision = cc.classify(cve, text, "openssh", rules=NO_OVERRIDES)
    assert decision is not None and decision.component == expected, cve
    assert decision.source.startswith("keyword:") and decision.matched and decision.matched in text


def test_a_keyword_rule_never_drops_even_the_windows_only_cve_it_only_moves_it_to_needs_checking():
    decision = cc.classify("CVE-2026-59998", SCANME["CVE-2026-59998"][2], "openssh", rules=NO_OVERRIDES)
    assert decision.component == "configured"      # GSSAPI keyword: labelled, still visible; only the reviewed override drops it


def test_a_description_that_names_a_client_tool_and_the_service_decides_nothing_and_unknown_text_decides_nothing():
    assert cc.classify("CVE-2030-0001", "ssh-agent and sshd both fail to check a path", "openssh", rules=NO_OVERRIDES) is None
    assert cc.classify("CVE-2030-0002", "A heap overflow in the login handling allows remote code execution.", "openssh", rules=NO_OVERRIDES) is None
    assert cc.classify("CVE-2030-0003", "anything", "apache", rules=NO_OVERRIDES) is None
    assert cc.classify("CVE-2030-0004", None, "openssh", rules=NO_OVERRIDES) is None


# ---- the engine: the real scanme case --------------------------------------------------------------------------------------------------------

def run_scanme(monkeypatch):
    seed_scanme()
    records = [with_text(cve, score, text) for cve, (_, score, text) in SCANME.items()]
    return run_engine(monkeypatch, records, tracker=None)


def test_scanme_the_eight_applicable_unpatched_cves_become_one_grouped_high_finding_and_the_windows_one_is_resolved_with_its_reason(monkeypatch):
    result = run_scanme(monkeypatch)
    group = [f for f in result.findings if f.check_id == "cve-group:openssh"]
    assert len(group) == 1
    g = group[0]
    assert g.confidence == "confirmed" and g.severity == "high" and g.cve_id is None and g.scored
    assert g.title == "OpenSSH has 8 known vulnerabilities that are not fixed on this server – update OpenSSH or upgrade the OS"
    inside = {i["cve"]: i for i in g.details["group"]["items"]}
    assert set(inside) == {c for c, v in SCANME.items() if v[0] != "not_applicable"} and g.details["group"]["count"] == 8
    assert {c: i["component"] for c, i in inside.items()} == {c: v[0] for c, v in SCANME.items() if v[0] != "not_applicable"}
    assert all(i["label"] and i["feature"] and i["reason"] and i["source"] == "override" for i in inside.values())
    assert g.details["group"]["by_part"] == {"server_default": 0, "configured": 4, "client": 4, "not_classified": 0} and g.details["group"]["critical_because"] == []
    # the individual CVEs: Needs checking, not scored, with their label
    singles = {f.cve_id: f for f in result.findings if f.cve_id}
    assert set(singles) == set(inside)
    for cve, f in singles.items():
        assert f.confidence == "possible" and not f.scored and f.details["grouped_into"] == "cve-group:openssh"
        assert f.details["setup"]["label"] == cc.load()["labels"][SCANME[cve][0]]
        assert f.details["component"]["reason"] and f.details["component"]["source"] == "override"
    assert singles["CVE-2023-38408"].details["setup"]["label"] == "Affects client tools on the server, not the SSH service itself"
    assert singles["CVE-2026-60000"].details["setup"]["label"] == "Applies only if this feature is configured" and "GSSAPI" in singles["CVE-2026-60000"].details["setup"]["text"]
    resolved = {r["cve"]: r for r in result.detail["resolved_by_distro"]}
    assert set(resolved) == {"CVE-2026-59998"} and resolved["CVE-2026-59998"]["status"] == "not_applicable" and "Windows Active Directory" in resolved["CVE-2026-59998"]["reason"]
    assert result.detail["components"] == {"client": 4, "configured": 4, "not_applicable": 1, "grouped_products": {"openssh": 8}}


def test_scanme_numbers_seven_confirmed_problems_and_score_63(monkeypatch):
    result = run_scanme(monkeypatch)
    other = [{"severity": s, "confidence": "confirmed"} for s in ("high", "high", "medium", "low", "low", "low", "info", "info")]      # the stored scan's non-CVE findings
    summary = scoring.summarize(other + [f.as_dict() for f in result.findings])
    assert summary["counts"] == {"critical": 0, "high": 3, "medium": 1, "low": 3, "info": 2}
    assert summary["confirmed"] == 7
    assert summary["score"] == 100 - (3 * 10 + 1 * 4 + 3 * 1) == 63
    assert summary["grade"] == "C"      # 60 and above is C (A 90, B 75, C 60, D 40)
    assert summary["needs_checking"] == 8      # the eight single CVEs, listed but not scored


def test_the_group_is_critical_when_one_unpatched_cve_is_on_the_cisa_list(monkeypatch):
    seed_scanme()
    with SessionLocal() as db:
        db.add(KevEntry(cve_id="CVE-2026-35414", name="x", vendor="OpenBSD", product="OpenSSH", date_added=None, due_date=None, ransomware=False, required_action=""))
        db.add(IntelStatus(source="kev", last_success_at=utc_now(), last_attempt_at=utc_now(), records=1))
        db.commit()
    records = [with_text(cve, score, text) for cve, (_, score, text) in SCANME.items()]
    result = run_engine(monkeypatch, records, tracker=None)
    g = next(f for f in result.findings if f.check_id == "cve-group:openssh")
    assert g.severity == "critical" and any("CISA" in r and "CVE-2026-35414" in r for r in g.details["group"]["critical_because"])
    inside = {i["cve"]: i for i in g.details["group"]["items"]}
    assert inside["CVE-2026-35414"]["kev"] is True and inside["CVE-2023-38408"]["kev"] is False
    assert any(f.cve_id == "CVE-2026-35414" for f in result.findings)      # still listed on its own, so it stays visible in "Fix first"


def test_the_group_is_critical_when_a_reviewed_override_says_the_service_itself_is_affected_in_its_default_setup(monkeypatch):
    seed_scanme()
    rules = copy.deepcopy(cc.load())
    next(r for r in rules["overrides"] if r["cve"] == "CVE-2026-60000").update(component="server_default", feature="")
    monkeypatch.setattr(cc, "load", lambda path=None: rules)
    records = [with_text(cve, score, text) for cve, (_, score, text) in SCANME.items()]
    result = run_engine(monkeypatch, records, tracker=None)
    g = next(f for f in result.findings if f.check_id == "cve-group:openssh")
    assert g.severity == "critical" and "CVE-2026-60000" in g.details["group"]["critical_because"][0]
    single = next(f for f in result.findings if f.cve_id == "CVE-2026-60000")
    assert single.confidence == "possible" and single.details["setup"]["label"].startswith("Counted once in the grouped finding")


@pytest.mark.parametrize("score, severity", [(9.8, "critical"), (9.0, "critical"), (8.9, "high"), (5.0, "high")])
def test_an_unpatched_cve_with_no_rule_is_counted_in_the_group_and_stays_listed_never_hidden_and_a_critical_score_raises_the_group(monkeypatch, score, severity):
    seed(fix("CVE-2016-10009", "1:6.6p1-2ubuntu2.10"), fix("CVE-2031-0001", "1:6.6p1-2ubuntu2.40"))
    result = run_engine(monkeypatch, [with_text("CVE-2031-0001", score, "A heap overflow in the login handling allows remote code execution.")], tracker=None)
    g = next(f for f in result.findings if f.check_id == "cve-group:openssh")
    assert g.severity == severity and g.details["group"]["count"] == 1 and g.details["group"]["by_part"]["not_classified"] == 1
    assert g.details["group"]["critical_because"] == (["CVE-2031-0001: includes a critical vulnerability not yet classified"] if severity == "critical" else [])
    assert "1 known vulnerability that is not fixed" in g.title
    single = next(f for f in result.findings if f.cve_id == "CVE-2031-0001")
    assert single.confidence == "possible" and single.details["grouped_into"] == "cve-group:openssh"


def test_a_critical_score_on_a_classified_cve_does_not_raise_the_group_only_unclassified_ones_do(monkeypatch):
    result = run_scanme(monkeypatch)      # CVE-2023-38408 has CVSS 9.8 but is reviewed as a client tool
    g = next(f for f in result.findings if f.check_id == "cve-group:openssh")
    assert g.severity == "high" and g.details["group"]["critical_because"] == []


def test_a_cve_whose_nvd_conditions_are_not_met_is_listed_with_the_reason_not_silently_dropped(monkeypatch):
    from test_conditions import CVE_123158
    seed(fix("CVE-2016-10009", "1:6.6p1-2ubuntu2.10"))
    result = run_engine(monkeypatch, [CVE_123158], tracker=None)
    assert [f for f in result.findings if f.cve_id] == [] and result.detail["dropped_by_condition"] == 1
    row = next(r for r in result.detail["resolved_by_distro"] if r["cve"] == "CVE-2026-123158")
    assert row["status"] == "condition_not_met" and row["source"] == "NVD conditions" and "not the case for this server" in row["reason"]


def test_cves_that_are_not_unpatched_according_to_ubuntu_are_never_grouped_or_moved(monkeypatch):
    seed(fix("CVE-2016-10009", "1:6.6p1-2ubuntu2.10"), fix("CVE-2023-38408", "1:6.6p1-2ubuntu2.11"))      # fixed in the installed version: resolved by Ubuntu
    result = run_engine(monkeypatch, [with_text("CVE-2023-38408", 9.8, SCANME["CVE-2023-38408"][2])], tracker=None)
    assert [f for f in result.findings if f.check_id.startswith("cve-group")] == [] and [f for f in result.findings if f.cve_id] == []
    assert [r["cve"] for r in result.detail["resolved_by_distro"]] == ["CVE-2023-38408"] and result.detail["resolved_by_distro"][0]["status"] == "fixed"
