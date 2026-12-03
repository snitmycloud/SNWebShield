from app.cli import replay_findings


def row(severity, confidence="confirmed"):
    return {"severity": severity, "confidence": confidence}


def test_the_replayed_score_counts_the_other_checks_too_and_never_goes_below_zero():
    other = [row("high"), row("high"), row("medium"), row("low"), row("low"), row("low"), row("info")]      # what the stored scanme scan had besides CVEs
    before = replay_findings.full_summary(other, [row("high", "possible")] * 100)
    assert (before["confirmed"], before["penalty"], before["score"], before["grade"]) == (6, 26, 74, "C")
    cves = [row("critical")] + [row("high")] * 3 + [row("medium")] * 5 + [row("high", "possible")] * 72
    after = replay_findings.full_summary(other, cves)
    assert after["counts"] == {"critical": 1, "high": 5, "medium": 6, "low": 3, "info": 1}
    assert (after["confirmed"], after["penalty"], after["score"], after["grade"]) == (15, 67, 33, "F")
    assert after["problems"]["total"] == 15      # nothing here says what product it is, so each stays its own problem
