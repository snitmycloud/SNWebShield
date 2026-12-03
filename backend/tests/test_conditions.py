"""NVD conditions ("running on" / "with"): CVE-2026-123158 (OpenSSH, Alpine only) and a normal CVE as fixtures."""
import copy

import pytest

from app.services import conditions as cd, cve_audit, engine_vulns as ev, identify_items

SSH_CPE = "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"


def alpine(start=None, end=None):
    match = {"vulnerable": False, "criteria": "cpe:2.3:o:alpinelinux:alpine_linux:*:*:*:*:*:*:*:*", "versionEndExcluding": end}
    if start:
        match["versionStartIncluding"] = start
    return match


# CVE-2026-123158 as NVD publishes it (shortened): OpenSSH before 10.6 AND (Alpine Linux in one of four release ranges).
CVE_123158 = {"cve": {
    "id": "CVE-2026-123158", "vulnStatus": "Analyzed",
    "descriptions": [{"lang": "en", "value": "sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, lacks a workaround for a password authentication "
                                             "bypass. An example of a platform using musl libc without PAM is Alpine Linux."}],
    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 8.1, "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
    "configurations": [{"operator": "AND", "nodes": [
        {"operator": "OR", "negate": False, "cpeMatch": [
            {"vulnerable": True, "criteria": SSH_CPE, "versionEndExcluding": "10.6"},
            {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:10.6:-:*:*:*:*:*:*"},
            {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:10.6:p1:*:*:*:*:*:*"}]},
        {"operator": "OR", "negate": False, "cpeMatch": [alpine(end="3.21.10"), alpine("3.22.0", "3.22.8"), alpine("3.23.0", "3.23.8"), alpine("3.24.0", "3.24.4")]}]}]}}

# A normal CVE: one setup, no conditions (Apache HTTP Server 2.4.0 to 2.4.25).
CVE_NORMAL = {"cve": {
    "id": "CVE-2017-3167", "vulnStatus": "Analyzed",
    "descriptions": [{"lang": "en", "value": "In Apache httpd 2.2.x before 2.2.33 and 2.4.x before 2.4.26, use of the ap_get_basic_auth_pw() function outside of the authentication phase may lead to authentication requirements being bypassed."}],
    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
    "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "versionStartIncluding": "2.4.0", "versionEndIncluding": "2.4.25"}]}]}]}}

UBUNTU = cd.facts_for("ubuntu", "OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13")
UNKNOWN = cd.Facts()


def advisory(record, vendor, product):
    return ev.normalize_nvd({"totalResults": 1, "vulnerabilities": [record]}, vendor, product)["advisories"][0]


def item(version, key="openssh", family=None, text=""):
    found = identify_items.Item("cpe", key, ev.identify_items._MAP["products"][key]["label"], version, 22, "example.com:22", context_text=text)
    found.family = family
    return found


# ---- reading the conditions -------------------------------------------------------------------------------------------------------------------

def test_the_alpine_condition_is_kept_as_a_node_next_to_the_openssh_range():
    configs = cd.configs_from_nvd(CVE_123158["cve"]["configurations"], "openbsd", "openssh")
    assert len(configs) == 1
    config = configs[0]
    assert {"start_including": None, "start_excluding": None, "end_including": None, "end_excluding": "10.6"} in config["ranges"]
    assert any(r.get("exact") == "10.6p1" for r in config["ranges"])
    assert len(config["nodes"]) == 1 and len(config["nodes"][0]["matches"]) == 4
    assert all("alpine_linux" in m["criteria"] and m["vulnerable"] is False for m in config["nodes"][0]["matches"])


def test_a_normal_cve_has_a_range_and_no_conditions():
    configs = cd.configs_from_nvd(CVE_NORMAL["cve"]["configurations"], "apache", "http_server")
    assert len(configs) == 1 and configs[0]["nodes"] == [] and configs[0]["ranges"][0]["start_including"] == "2.4.0"


def test_a_cve_about_another_product_has_no_setups_for_ours():
    assert cd.configs_from_nvd(CVE_NORMAL["cve"]["configurations"], "openbsd", "openssh") == []


# ---- CVE-2026-123158 -------------------------------------------------------------------------------------------------------------------------

def test_cve_2026_123158_is_dropped_for_an_ubuntu_server_because_it_is_not_alpine():
    result = cd.assess(advisory(CVE_123158, "openbsd", "openssh"), "6.6.1p1", UBUNTU)
    assert result["status"] == "dropped" and result["dropped_because"] == ["the server runs Alpine Linux"]


def test_the_same_cve_is_kept_and_relabelled_when_we_cannot_tell_the_operating_system():
    result = cd.assess(advisory(CVE_123158, "openbsd", "openssh"), "6.6.1p1", UNKNOWN)
    assert result["status"] == "conditional" and result["conditions"] == ["the server runs Alpine Linux"]
    assert cd.conditions_text(result["conditions"]) == "It applies only if the server runs Alpine Linux. We cannot see this from outside."


def test_the_same_cve_stays_conditional_on_alpine_because_the_release_cannot_be_seen_from_outside():
    assert cd.assess(advisory(CVE_123158, "openbsd", "openssh"), "6.6.1p1", cd.Facts(os="linux", distro="alpine", libc="musl"))["status"] == "conditional"


def test_a_windows_server_is_not_alpine_either():
    assert cd.assess(advisory(CVE_123158, "openbsd", "openssh"), "6.6.1p1", cd.facts_for(None, "Apache/2.4.7 (Win32)"))["status"] == "dropped"


def test_a_version_outside_the_openssh_range_does_not_match_at_all():
    assert cd.assess(advisory(CVE_123158, "openbsd", "openssh"), "10.7", UNKNOWN)["status"] == "no_match"
    assert cd.assess(advisory(CVE_123158, "openbsd", "openssh"), "10.6p1", UNKNOWN)["status"] == "conditional"   # the exact listed version


def test_the_finding_for_cve_2026_123158_is_dropped_on_ubuntu_and_labelled_when_the_setup_is_unknown():
    adv = advisory(CVE_123158, "openbsd", "openssh")
    assert ev.advisory_finding(item("6.6.1p1", family="ubuntu", text="OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13"), adv) is None
    finding, outcome = ev.advisory_outcome(item("6.6.1p1"), adv)
    assert outcome == "conditional" and finding.confidence == "possible" and finding.group == "needs_checking" and not finding.scored
    assert finding.details["setup"] == {"label": "Applies only in specific setups", "conditions": ["the server runs Alpine Linux"]}
    assert "It applies only if the server runs Alpine Linux" in finding.caveat and finding.cvss_score == 8.1
    assert "needs_other_component" in finding.details["reasons"]


# ---- a normal CVE ----------------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("facts", [UBUNTU, UNKNOWN, cd.facts_for(None, "Apache (Win32)")])
def test_a_normal_cve_applies_whatever_we_know_about_the_server(facts):
    assert cd.assess(advisory(CVE_NORMAL, "apache", "http_server"), "2.4.7", facts) == {"status": "applies", "conditions": [], "dropped_because": []}


def test_a_normal_cve_keeps_its_old_behaviour_and_no_setup_label():
    finding, outcome = ev.advisory_outcome(item("2.4.7", key="apache"), advisory(CVE_NORMAL, "apache", "http_server"))
    assert outcome == "applies" and "setup" not in finding.details and "needs_other_component" not in finding.details["reasons"]
    assert finding.cve_id == "CVE-2017-3167"
    assert finding.confidence == "possible" and finding.details["reasons"] == ["distro_unknown"]      # server software on an unknown system: the version alone confirms nothing


# ---- how conditions are evaluated ------------------------------------------------------------------------------------------------------------

def make_advisory(*nodes, operator="AND"):
    record = copy.deepcopy(CVE_NORMAL)
    record["cve"]["configurations"] = [{"operator": operator, "nodes": [record["cve"]["configurations"][0]["nodes"][0], *nodes]}]
    return advisory(record, "apache", "http_server")


def node(*criteria, operator="OR", negate=False):
    return {"operator": operator, "negate": negate, "cpeMatch": [{"vulnerable": False, "criteria": c} for c in criteria]}


LINUX = "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"
WINDOWS = "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"
MUSL = "cpe:2.3:a:musl-libc:musl:-:*:*:*:*:*:*:*"
PHP = "cpe:2.3:a:php:php:-:*:*:*:*:*:*:*"


def test_linux_and_windows_conditions_follow_the_detected_operating_system():
    assert cd.assess(make_advisory(node(LINUX)), "2.4.7", UBUNTU)["status"] == "applies"
    assert cd.assess(make_advisory(node(WINDOWS)), "2.4.7", UBUNTU)["status"] == "dropped"
    assert cd.assess(make_advisory(node(LINUX)), "2.4.7", cd.facts_for(None, "Apache (Win64)"))["status"] == "dropped"
    assert cd.assess(make_advisory(node(WINDOWS)), "2.4.7", UNKNOWN)["status"] == "conditional"


def test_the_musl_library_condition_is_dropped_on_a_glibc_distribution_and_unknown_otherwise():
    assert cd.assess(make_advisory(node(MUSL)), "2.4.7", UBUNTU)["status"] == "dropped"
    result = cd.assess(make_advisory(node(MUSL)), "2.4.7", UNKNOWN)
    assert result["status"] == "conditional" and "musl" in result["conditions"][0]


def test_a_component_we_cannot_see_stays_conditional_and_is_named_in_plain_words():
    result = cd.assess(make_advisory(node(PHP)), "2.4.7", UBUNTU)
    assert result["status"] == "conditional" and result["conditions"] == ["it also uses Php Php"]


def test_one_condition_that_clearly_fails_drops_the_setup_even_if_another_is_unknown():
    result = cd.assess(make_advisory(node(PHP), node(WINDOWS)), "2.4.7", UBUNTU)
    assert result["status"] == "dropped" and result["conditions"] == []   # the unknown PHP condition is not asked about: the setup cannot be this server


def test_either_of_two_listed_operating_systems_is_enough_and_a_negated_condition_flips():
    assert cd.assess(make_advisory(node(WINDOWS, LINUX)), "2.4.7", UBUNTU)["status"] == "applies"
    assert cd.assess(make_advisory(node(WINDOWS, negate=True)), "2.4.7", UBUNTU)["status"] == "applies"
    assert cd.assess(make_advisory(node(LINUX, negate=True)), "2.4.7", UBUNTU)["status"] == "dropped"


def test_a_second_setup_without_conditions_keeps_the_cve():
    record = copy.deepcopy(CVE_NORMAL)
    record["cve"]["configurations"] = [{"operator": "AND", "nodes": [CVE_NORMAL["cve"]["configurations"][0]["nodes"][0], node(WINDOWS)]},
                                       {"nodes": [CVE_NORMAL["cve"]["configurations"][0]["nodes"][0]]}]
    assert cd.assess(advisory(record, "apache", "http_server"), "2.4.7", UBUNTU)["status"] == "applies"


def test_an_advisory_cached_before_conditions_were_kept_behaves_as_before():
    old = {"id": "CVE-2020-0001", "and_config": True, "ranges": [], "source": "nvd"}
    assert cd.assess(old, "1.0", UBUNTU)["status"] == "conditional" and cd.assess({**old, "and_config": False}, "1.0", UBUNTU)["status"] == "no_match"


def test_a_banner_that_names_a_distribution_or_windows_gives_the_facts_and_nothing_else_does():
    assert UBUNTU == cd.Facts("linux", "ubuntu", "glibc")
    assert cd.facts_for(None, "Microsoft-IIS/10.0 (Windows)").os == "windows"
    assert cd.facts_for(None, "Apache/2.4.7") == UNKNOWN and cd.facts_for("debian").libc == "glibc"


# ---- the audit report -------------------------------------------------------------------------------------------------------------------------

def test_the_audit_counts_how_many_findings_are_dropped_or_relabelled_by_conditions():
    rows = [cve_audit.evaluate(CVE_123158, "CVE-2026-123158", "openssh", "6.6.1p1", 8.1, UBUNTU),
            cve_audit.evaluate(CVE_123158, "CVE-2026-123158", "openssh", "6.6.1p1", 8.1, UNKNOWN),
            cve_audit.evaluate(CVE_NORMAL, "CVE-2017-3167", "apache", "2.4.7", 9.8, UBUNTU)]
    assert [r["condition"] for r in rows] == ["dropped", "conditional", "applies"]
    assert all(r["verdict"] == "ok" for r in rows)   # the id exists and the range includes the version in all three
    summary = cve_audit.summarize(rows)
    assert summary["dropped_by_condition"] == 1 and summary["relabelled_specific_setups"] == 1 and summary["wrong"] == 0
    assert rows[0]["dropped_because"] == ["the server runs Alpine Linux"]


# ---- the whole engine ------------------------------------------------------------------------------------------------------------------------

def run_engine(monkeypatch, banner, records, max_per_item=None):
    import asyncio
    from app.db.session import SessionLocal
    from app.services import vuln_sources
    from app.services.detect_runner import ScanContext, ScanState
    from app.services.detect_versions import PortProbe

    monkeypatch.setattr(vuln_sources, "http_json", lambda *a, **k: {"totalResults": len(records), "vulnerabilities": records})
    if max_per_item:
        monkeypatch.setattr(ev, "MAX_PER_ITEM", max_per_item)
    state = ScanState()
    state.probes = [PortProbe(port=22, service="ssh", product="OpenSSH", version="6.6.1p1", banner=banner)]

    class Guard:
        def check(self):
            pass
    ctx = ScanContext(scan_id="s", domain="example.com", ip="203.0.113.7", sessions=SessionLocal)
    return asyncio.run(ev.VulnerabilityEngine().run(ctx, state, Guard()))


def openssh_normal(cve_id):
    record = copy.deepcopy(CVE_NORMAL)
    record["cve"]["id"] = cve_id
    record["cve"]["configurations"][0]["nodes"][0]["cpeMatch"][0].update(criteria=SSH_CPE, versionStartIncluding="6.0", versionEndIncluding="6.9")
    return record


def test_on_an_ubuntu_banner_the_engine_drops_the_alpine_only_cve_and_counts_it(monkeypatch):
    result = run_engine(monkeypatch, "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13", [CVE_123158, openssh_normal("CVE-2016-0001")])
    ids = [f.cve_id for f in result.findings if f.cve_id]
    assert ids == ["CVE-2016-0001"] and result.detail["dropped_by_condition"] == 1 and result.detail["applies_only_in_specific_setups"] == 0


def test_with_no_operating_system_clue_the_engine_keeps_it_labelled_and_counts_it(monkeypatch):
    result = run_engine(monkeypatch, "SSH-2.0-OpenSSH_6.6.1p1", [CVE_123158, openssh_normal("CVE-2016-0001")])
    by_id = {f.cve_id: f for f in result.findings if f.cve_id}
    assert set(by_id) == {"CVE-2016-0001", "CVE-2026-123158"} and result.detail["dropped_by_condition"] == 0 and result.detail["applies_only_in_specific_setups"] == 1
    assert by_id["CVE-2026-123158"].details["setup"]["label"] == "Applies only in specific setups" and by_id["CVE-2026-123158"].group == "needs_checking"
    assert "setup" not in by_id["CVE-2016-0001"].details


def test_dropped_cves_do_not_use_up_the_shown_list_or_the_more_not_shown_count(monkeypatch):
    records = [CVE_123158] + [openssh_normal(f"CVE-2016-{n:04d}") for n in range(1, 5)]
    result = run_engine(monkeypatch, "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13", records, max_per_item=3)
    assert len([f for f in result.findings if f.check_id.startswith("cve:")]) == 3
    more = [f for f in result.findings if f.check_id.startswith("cve-more:")]
    assert len(more) == 1 and "1 more" in more[0].title and result.detail["dropped_by_condition"] == 1   # 4 real ones: 3 shown, 1 more (the dropped one is not counted)


# ---- CVEs about OTHER products that merely run on Apache (the three wrong ids of the first audit) -------------------------------------------------

def runs_on_apache(cve_id, own_cpe):
    """Like CVE-2013-4365 (mod_fcgid) or CVE-2007-4723 (Ragnarok panel): the vulnerable thing is another product; Apache HTTP Server is only 'running on'."""
    return {"cve": {"id": cve_id, "vulnStatus": "Modified", "descriptions": [{"lang": "en", "value": "A flaw in a module for the Apache HTTP Server."}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}}]},
                    "configurations": [{"operator": "AND", "nodes": [
                        {"operator": "OR", "negate": False, "cpeMatch": [{"vulnerable": True, "criteria": own_cpe}]},
                        {"operator": "OR", "negate": False, "cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"}]}]}]}}


def test_a_cve_about_a_module_that_runs_on_apache_is_not_a_finding_for_apache_itself():
    records = [CVE_NORMAL, runs_on_apache("CVE-2013-4365", "cpe:2.3:a:apache:mod_fcgid:*:*:*:*:*:*:*:*"),
               runs_on_apache("CVE-2007-4723", "cpe:2.3:a:ragnarok_online_control_panel_project:ragnarok_online_control_panel:4.3.4a:*:*:*:*:*:*:*")]
    result = ev.normalize_nvd({"totalResults": 3, "vulnerabilities": records}, "apache", "http_server")
    assert [a["id"] for a in result["advisories"]] == ["CVE-2017-3167"] and result["not_this_product"] == 2


def test_a_cve_nvd_has_not_analysed_yet_is_still_kept_as_unverified_not_dropped():
    record = copy.deepcopy(CVE_NORMAL)
    record["cve"]["configurations"] = []
    result = ev.normalize_nvd({"totalResults": 1, "vulnerabilities": [record]}, "apache", "http_server")
    assert len(result["advisories"]) == 1 and result["not_this_product"] == 0


def test_the_nvd_question_asks_only_for_cves_where_the_product_is_the_vulnerable_one(monkeypatch):
    from app.services import vuln_sources
    sent = {}

    def fake(source, method, path, *, params=None, **kw):
        sent.update(params)
        return {"totalResults": 0, "vulnerabilities": []}
    monkeypatch.setattr(vuln_sources, "http_json", fake)
    ev._fetch_nvd("apache", "http_server", "2.4.7", False, None)()
    assert sent["cpeName"].startswith("cpe:2.3:a:apache:http_server:2.4.7") and "isVulnerable" in sent


def test_the_engine_cache_key_changed_so_answers_cached_before_the_fix_are_not_reused(monkeypatch):
    seen = []
    from app.services import vuln_cache
    real = vuln_cache.get

    def spy(sessions, source, key, fetch, **kw):
        seen.append(key)
        return real(sessions, source, key, fetch, **kw)
    monkeypatch.setattr(vuln_cache, "get", spy)
    run_engine(monkeypatch, "SSH-2.0-OpenSSH_6.6.1p1", [CVE_NORMAL])
    assert seen and all(k.startswith(f"v{ev.NVD_CACHE_VERSION}:") for k in seen) and ev.NVD_CACHE_VERSION >= 4


# ---- which CVSS score is shown ---------------------------------------------------------------------------------------------------------------

def metric(score, kind, source):
    return {"source": source, "type": kind, "cvssData": {"baseScore": score, "vectorString": f"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L#{score}"}}


def test_nvds_own_primary_score_is_shown_not_the_first_one_listed():
    # CVE-2026-60002: the CNA (MITRE) lists 7.7 first, NVD's own analysis says 9.4
    metrics = {"cvssMetricV31": [metric(7.7, "Secondary", "cve@mitre.org"), metric(9.4, "Primary", "nvd@nist.gov")]}
    score, vector = ev._score_from_nvd_metrics(metrics)
    assert score == 9.4 and vector.endswith("#9.4")


def test_with_no_primary_score_the_first_listed_is_used_and_older_versions_are_the_fallback():
    assert ev._score_from_nvd_metrics({"cvssMetricV31": [metric(5.0, "Secondary", "a"), metric(6.0, "Secondary", "b")]})[0] == 5.0
    assert ev._score_from_nvd_metrics({"cvssMetricV2": [{"type": "Primary", "cvssData": {"baseScore": 4.3, "vectorString": "AV:N"}}]})[0] == 4.3
    assert ev._score_from_nvd_metrics({"cvssMetricV31": [{"type": "Primary"}, {"cvssData": {}}], "cvssMetricV30": [metric(8.0, "Primary", "nvd")]})[0] == 8.0
    assert ev._score_from_nvd_metrics({}) == (None, None)


def test_the_severity_follows_the_primary_score():
    record = copy.deepcopy(CVE_NORMAL)
    record["cve"]["metrics"] = {"cvssMetricV31": [metric(7.7, "Secondary", "cve@mitre.org"), metric(9.4, "Primary", "nvd@nist.gov")]}
    adv = advisory(record, "apache", "http_server")
    assert adv["score"] == 9.4
    finding, _ = ev.advisory_outcome(item("2.4.7", key="apache"), adv)
    assert finding.cvss_score == 9.4 and finding.severity == "critical"


# ---- distribution variants -------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("vendor,product,expected", [
    ("redhat", "enterprise_linux_desktop", "rhel"), ("redhat", "enterprise_linux_server", "rhel"), ("redhat", "enterprise_linux", "rhel"), ("redhat", "rhel_eus", "rhel"),
    ("canonical", "ubuntu_linux", "ubuntu"), ("debian", "debian_linux", "debian"), ("suse", "linux_enterprise_server", "suse"), ("alpinelinux", "alpine_linux", "alpine"),
    ("redhat", "jboss_enterprise_application_platform", None), ("linux", "linux_kernel", None)])
def test_distribution_variants_are_recognised(vendor, product, expected):
    assert cd.distro_of(vendor, product) == expected


def test_a_red_hat_only_cve_like_cve_2008_3844_is_dropped_on_an_ubuntu_server_and_kept_when_unknown():
    rh = lambda p: {"vulnerable": False, "criteria": f"cpe:2.3:o:redhat:{p}:4.0:*:*:*:*:*:*:*"}
    record = copy.deepcopy(CVE_123158)
    record["cve"]["id"] = "CVE-2008-3844"
    record["cve"]["configurations"][0]["nodes"][1] = {"operator": "OR", "negate": False, "cpeMatch": [rh("enterprise_linux"), rh("enterprise_linux_desktop"), rh("enterprise_linux_server")]}
    adv = advisory(record, "openbsd", "openssh")
    assert cd.assess(adv, "6.6.1p1", UBUNTU)["status"] == "dropped"
    unknown = cd.assess(adv, "6.6.1p1", UNKNOWN)
    assert unknown["status"] == "conditional" and unknown["conditions"] == ["the server runs Red Hat / CentOS"]


# ---- CISA-listed findings are never cut by the per-software limit -----------------------------------------------------------------------------

def test_a_cisa_listed_cve_always_stays_in_the_list_even_when_its_score_is_low_and_the_limit_is_reached(monkeypatch):
    from datetime import date
    from app.db.session import SessionLocal
    from app.models.intel import IntelStatus, KevEntry
    from app.core.time import utc_now
    with SessionLocal() as db:
        db.add(KevEntry(cve_id="CVE-2016-0099", name="Exploited flaw", vendor="OpenBSD", product="OpenSSH", date_added=date(2024, 1, 1), due_date=None, ransomware=False, required_action=""))
        db.add(IntelStatus(source="kev", last_success_at=utc_now(), last_attempt_at=utc_now(), records=1))
        db.commit()
    records = []
    for n in range(1, 6):
        record = openssh_normal(f"CVE-2016-{n:04d}")
        record["cve"]["metrics"] = {"cvssMetricV31": [metric(9.0 - n / 10, "Primary", "nvd@nist.gov")]}
        records.append(record)
    quiet = openssh_normal("CVE-2016-0099")
    quiet["cve"]["metrics"] = {"cvssMetricV31": [metric(2.0, "Primary", "nvd@nist.gov")]}          # the lowest score of all
    result = run_engine(monkeypatch, "SSH-2.0-OpenSSH_6.6.1p1", records + [quiet], max_per_item=3)
    shown = [f.cve_id for f in result.findings if f.cve_id]
    assert "CVE-2016-0099" in shown and shown[0] == "CVE-2016-0099"                                 # listed, first, and not cut
    assert len(shown) == 3                                                                           # the limit still applies to the rest
    more = [f for f in result.findings if f.check_id.startswith("cve-more:")]
    assert len(more) == 1 and "3 more" in more[0].title


def test_without_kev_data_the_limit_works_as_before(monkeypatch):
    records = [openssh_normal(f"CVE-2016-{n:04d}") for n in range(1, 6)]
    result = run_engine(monkeypatch, "SSH-2.0-OpenSSH_6.6.1p1", records, max_per_item=3)
    assert len([f for f in result.findings if f.cve_id]) == 3 and any(f.check_id.startswith("cve-more:") for f in result.findings)
