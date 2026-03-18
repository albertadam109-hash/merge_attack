from app.services.repository import AlertRepository


def test_repository_summary_matches_demo_dataset(repository: AlertRepository) -> None:
    summary = repository.dashboard().summary

    assert summary.total_alerts == 24
    assert summary.actionable_alerts == 15
    assert summary.suppressed_alerts == 9
    assert summary.active_cases == 3


def test_high_risk_alert_is_escalated_as_p1(repository: AlertRepository) -> None:
    alert = repository.get_alert("ALRT-005")

    assert alert is not None
    assert alert.priority == "P1"
    assert alert.score >= 85
    assert alert.case_id == "CASE-001"


def test_duplicate_and_benign_noise_are_suppressed(repository: AlertRepository) -> None:
    duplicate = repository.get_alert("ALRT-002")
    scanner_noise = repository.get_alert("ALRT-015")
    repeated_beacon = repository.get_alert("ALRT-023")

    assert duplicate is not None
    assert duplicate.suppressed is True
    assert "自动折叠" in duplicate.suppression_reasons[0]

    assert scanner_noise is not None
    assert scanner_noise.priority == "已抑制"
    assert scanner_noise.duplicate_count == 2

    assert repeated_beacon is not None
    assert repeated_beacon.suppressed is False
    assert repeated_beacon.duplicate_count == 2


def test_case_correlation_groups_campaign_into_storyline(repository: AlertRepository) -> None:
    top_case = repository.list_cases()[0]

    assert top_case.case_name == "Red Kestrel"
    assert top_case.priority == "P1"
    assert "Credential Access" in top_case.tactics
    assert top_case.alert_count == 6


def test_policy_update_recalculates_scores(repository: AlertRepository) -> None:
    before = repository.get_alert("ALRT-005")
    policy = repository.get_policy()
    policy.false_positive_penalty_multiplier = 0.5
    repository.update_policy(policy)
    after = repository.get_alert("ALRT-005")

    assert before is not None and after is not None
    assert after.score < before.score
