from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from statistics import mean

from app.services.models import (
    AlertRecord,
    CaseSummary,
    DashboardPayload,
    DashboardSummary,
    MetricPoint,
    ProcessedAlert,
    ScoringPolicy,
    TimelinePoint,
)
from app.services.scoring import AlertScorer, TACTIC_ORDER, build_default_policy


TACTIC_STAGE_BUCKET = {
    "Reconnaissance": "early",
    "Resource Development": "early",
    "Initial Access": "early",
    "Execution": "early",
    "Persistence": "mid",
    "Privilege Escalation": "mid",
    "Defense Evasion": "mid",
    "Credential Access": "mid",
    "Discovery": "mid",
    "Lateral Movement": "late",
    "Collection": "late",
    "Command and Control": "late",
    "Exfiltration": "late",
    "Impact": "late",
}


class DisjointSet:
    def __init__(self, size: int) -> None:
        self.parent = list(range(size))

    def find(self, node: int) -> int:
        if self.parent[node] != node:
            self.parent[node] = self.find(self.parent[node])
        return self.parent[node]

    def union(self, left: int, right: int) -> None:
        left_root = self.find(left)
        right_root = self.find(right)
        if left_root != right_root:
            self.parent[right_root] = left_root


class AlertAnalyticsEngine:
    def __init__(self, policy: ScoringPolicy | None = None) -> None:
        self.policy = policy or build_default_policy()
        self.scorer = AlertScorer(self.policy)
        self.duplicate_window = timedelta(minutes=self.policy.duplicate_window_minutes)
        self.correlation_window = timedelta(hours=self.policy.correlation_window_hours)
        self.benign_context_tags = set(self.policy.benign_context_tags)

    def process(self, alerts: list[AlertRecord]) -> tuple[list[ProcessedAlert], list[CaseSummary], DashboardPayload]:
        processed = [
            ProcessedAlert(**alert.model_dump(), fingerprint=self._build_fingerprint(alert))
            for alert in sorted(alerts, key=lambda item: (item.timestamp, item.alert_id))
        ]

        self._apply_duplicate_suppression(processed)
        self._apply_benign_suppression(processed)

        for alert in processed:
            self.scorer.score_alert(alert)

        cases = self._build_cases(processed)
        dashboard = self._build_dashboard(processed, cases)
        return processed, cases, dashboard

    def score_single(self, alert: AlertRecord) -> ProcessedAlert:
        processed = ProcessedAlert(**alert.model_dump(), fingerprint=self._build_fingerprint(alert))
        self._apply_benign_suppression([processed])
        return self.scorer.score_alert(processed)

    def _build_fingerprint(self, alert: AlertRecord) -> str:
        parts = [
            alert.source.lower(),
            alert.rule_name.lower(),
            alert.host.lower(),
            alert.user.lower(),
            (alert.indicator or alert.technique_id).lower(),
        ]
        return "|".join(parts)

    def _apply_duplicate_suppression(self, alerts: list[ProcessedAlert]) -> None:
        last_seen: dict[str, ProcessedAlert] = {}
        for alert in alerts:
            existing = last_seen.get(alert.fingerprint)
            if existing and alert.timestamp - existing.timestamp <= self.duplicate_window:
                existing.duplicate_count += 1
                alert.duplicate_count = existing.duplicate_count
                alert.suppressed = True
                alert.status = "suppressed"
                alert.parent_alert_id = existing.alert_id
                alert.suppression_reasons.append(
                    f"在 {self.policy.duplicate_window_minutes} 分钟窗口内与 {existing.alert_id} 判定为重复爆发，已自动折叠。"
                )
                continue
            last_seen[alert.fingerprint] = alert

    def _apply_benign_suppression(self, alerts: list[ProcessedAlert]) -> None:
        for alert in alerts:
            if alert.suppressed:
                continue

            benign_context = set(alert.tags).intersection(self.benign_context_tags)
            if (
                alert.false_positive_likelihood >= self.policy.high_noise_false_positive_threshold
                and alert.intel_confidence <= self.policy.low_intel_threshold
                and alert.asset_criticality <= self.policy.low_criticality_threshold
            ):
                alert.suppressed = True
                alert.status = "suppressed"
                alert.suppression_reasons.append("误报概率高、情报可信度低且资产重要性较低，符合高噪声压制条件。")
                continue

            if benign_context and alert.false_positive_likelihood >= self.policy.benign_context_false_positive_threshold:
                alert.suppressed = True
                alert.status = "suppressed"
                alert.suppression_reasons.append("命中扫描器、补丁、备份或服务账号等良性上下文策略，已自动压制。")
                continue

    def _correlation_score(self, left: ProcessedAlert, right: ProcessedAlert) -> float:
        if right.timestamp - left.timestamp > self.correlation_window:
            return 0.0

        if left.campaign and right.campaign and left.campaign == right.campaign:
            return 6.0

        shared_host = left.host == right.host
        shared_user = left.user == right.user
        shared_src = left.src_ip == right.src_ip
        shared_indicator = bool(left.indicator and left.indicator == right.indicator)
        tactic_distance = abs(TACTIC_ORDER.get(left.tactic, 99) - TACTIC_ORDER.get(right.tactic, 99))
        close_in_time = right.timestamp - left.timestamp <= timedelta(hours=2)
        high_value = left.asset_criticality >= 4 or right.asset_criticality >= 4
        shared_anchor = shared_host or shared_user or shared_src or shared_indicator

        if not shared_anchor:
            return 0.0

        score = 0.0

        if shared_indicator:
            score += 4.0
        if shared_host:
            score += 2.5
        if shared_user:
            score += 1.0 if left.user.startswith("svc") or right.user.startswith("svc") else 2.0
        if shared_src:
            score += 1.5
        if left.business_unit == right.business_unit:
            score += 0.5
        if tactic_distance <= 2:
            score += 2.0
        elif tactic_distance <= 4:
            score += 1.0
        if close_in_time:
            score += 1.0
        if high_value:
            score += 0.5
        return score

    def _is_correlated(self, left: ProcessedAlert, right: ProcessedAlert) -> bool:
        return self._correlation_score(left, right) >= 3.5

    def _build_cases(self, alerts: list[ProcessedAlert]) -> list[CaseSummary]:
        actionable = [alert for alert in alerts if not alert.suppressed]
        if not actionable:
            return []

        disjoint_set = DisjointSet(len(actionable))
        for left_index, left in enumerate(actionable):
            for right_index in range(left_index + 1, len(actionable)):
                right = actionable[right_index]
                if self._is_correlated(left, right):
                    disjoint_set.union(left_index, right_index)

        grouped: dict[int, list[ProcessedAlert]] = defaultdict(list)
        for index, alert in enumerate(actionable):
            grouped[disjoint_set.find(index)].append(alert)

        provisional_cases: list[CaseSummary] = []
        for alerts_in_case in grouped.values():
            alerts_in_case.sort(key=lambda item: (item.timestamp, item.alert_id))
            tactics = sorted(
                {alert.tactic for alert in alerts_in_case},
                key=lambda tactic: TACTIC_ORDER.get(tactic, 99),
            )
            hosts = sorted({alert.host for alert in alerts_in_case})
            users = sorted({alert.user for alert in alerts_in_case})
            campaigns = [alert.campaign for alert in alerts_in_case if alert.campaign]
            dominant_campaign = Counter(campaigns).most_common(1)[0][0] if campaigns else None

            base_score = max(alert.score for alert in alerts_in_case)
            stage_bonus = min(len(tactics) * self.policy.case_stage_bonus_multiplier, self.policy.case_stage_bonus_limit)
            spread_bonus = min(
                len(hosts) * self.policy.case_host_spread_bonus
                + max(len(users) - 1, 0) * self.policy.case_user_spread_bonus,
                self.policy.case_spread_bonus_limit,
            )
            intel_bonus = min(
                mean(alert.intel_confidence for alert in alerts_in_case) * self.policy.case_intel_bonus_multiplier,
                self.policy.case_intel_bonus_limit,
            )
            privileged_bonus = (
                self.policy.case_privileged_bonus
                if any(alert.privilege_level == "domain_admin" for alert in alerts_in_case)
                else 0.0
            )
            stage_coverage_bonus = min(len({TACTIC_STAGE_BUCKET.get(alert.tactic, "mid") for alert in alerts_in_case}) * 2.5, 7.5)
            campaign_bonus = 4.0 if dominant_campaign else 0.0
            case_score = self.scorer.clamp_score(
                base_score + stage_bonus + spread_bonus + intel_bonus + privileged_bonus + stage_coverage_bonus + campaign_bonus
            )
            priority = self.scorer.priority_for_case(case_score, tactics)

            storyline = " -> ".join(tactics[:6])
            case_name = dominant_campaign or f"{hosts[0]} 关联案件"
            owner = "应急响应组" if priority == "P1" else "二线威胁狩猎" if priority == "P2" else "二线 SOC"
            status = "需升级" if priority in {"P1", "P2"} else "继续研判"

            provisional_cases.append(
                CaseSummary(
                    case_id="",
                    case_name=case_name,
                    campaign=dominant_campaign,
                    priority=priority,
                    score=case_score,
                    status=status,
                    recommended_owner=owner,
                    alert_count=len(alerts_in_case),
                    host_count=len(hosts),
                    user_count=len(users),
                    tactic_count=len(tactics),
                    first_seen=alerts_in_case[0].timestamp,
                    last_seen=alerts_in_case[-1].timestamp,
                    hosts=hosts,
                    users=users,
                    tactics=tactics,
                    alert_ids=[alert.alert_id for alert in alerts_in_case],
                    recommended_actions=self.scorer.build_case_actions(alerts_in_case),
                    storyline=storyline,
                )
            )

        provisional_cases.sort(key=lambda item: (-item.score, item.first_seen))

        alert_lookup = {alert.alert_id: alert for alert in actionable}
        for index, case in enumerate(provisional_cases, start=1):
            case.case_id = f"CASE-{index:03d}"
            for alert_id in case.alert_ids:
                alert_lookup[alert_id].case_id = case.case_id
                alert_lookup[alert_id].case_name = case.case_name
        return provisional_cases

    def _build_dashboard(self, alerts: list[ProcessedAlert], cases: list[CaseSummary]) -> DashboardPayload:
        actionable = [alert for alert in alerts if not alert.suppressed]
        suppressed = [alert for alert in alerts if alert.suppressed]

        priority_counter = Counter(alert.priority for alert in actionable)
        tactic_counter = Counter(alert.tactic for alert in actionable)
        suppression_counter = Counter(
            reason
            for alert in suppressed
            for reason in (alert.suppression_reasons[:1] or ["其他压制原因"])
        )

        summary = DashboardSummary(
            total_alerts=len(alerts),
            actionable_alerts=len(actionable),
            suppressed_alerts=len(suppressed),
            suppression_rate=round((len(suppressed) / len(alerts) * 100) if alerts else 0.0, 1),
            p1_alerts=priority_counter.get("P1", 0),
            p2_alerts=priority_counter.get("P2", 0),
            active_cases=len(cases),
            highest_case_score=round(max((case.score for case in cases), default=0.0), 1),
            mean_actionable_score=round(mean(alert.score for alert in actionable), 1) if actionable else 0.0,
        )

        timeline_buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"actionable": 0, "suppressed": 0})
        for alert in alerts:
            bucket = alert.timestamp.strftime("%m-%d %H:00")
            timeline_buckets[bucket]["suppressed" if alert.suppressed else "actionable"] += 1

        latest_actionable = sorted(actionable, key=lambda item: (-item.score, item.timestamp))[:8]
        noisiest = sorted(suppressed, key=lambda item: (item.timestamp, item.alert_id), reverse=True)[:8]
        generated_at = max((alert.timestamp for alert in alerts), default=datetime.now(timezone.utc))

        return DashboardPayload(
            generated_at=generated_at,
            summary=summary,
            priority_distribution=[
                MetricPoint(label=label, value=priority_counter.get(label, 0))
                for label in ["P1", "P2", "P3", "P4"]
            ],
            tactic_distribution=[MetricPoint(label=label, value=value) for label, value in tactic_counter.most_common(8)],
            suppression_reasons=[
                MetricPoint(label=label, value=value) for label, value in suppression_counter.most_common(5)
            ],
            timeline=[
                TimelinePoint(
                    bucket=bucket,
                    actionable=counts["actionable"],
                    suppressed=counts["suppressed"],
                )
                for bucket, counts in sorted(timeline_buckets.items())
            ],
            latest_actionable=latest_actionable,
            suppressed_alerts=noisiest,
            cases=cases,
        )
