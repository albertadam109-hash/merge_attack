from __future__ import annotations

from collections import Counter

from app.services.models import Priority, ProcessedAlert, ScoreComponent, ScoringPolicy


DEFAULT_TACTIC_WEIGHTS = {
    "Reconnaissance": 4.0,
    "Resource Development": 3.0,
    "Initial Access": 8.0,
    "Execution": 8.0,
    "Persistence": 9.0,
    "Privilege Escalation": 10.0,
    "Defense Evasion": 9.0,
    "Credential Access": 12.0,
    "Discovery": 5.0,
    "Lateral Movement": 11.0,
    "Collection": 8.0,
    "Command and Control": 11.0,
    "Exfiltration": 12.0,
    "Impact": 13.0,
}

TACTIC_ORDER = {
    "Reconnaissance": 0,
    "Resource Development": 1,
    "Initial Access": 2,
    "Execution": 3,
    "Persistence": 4,
    "Privilege Escalation": 5,
    "Defense Evasion": 6,
    "Credential Access": 7,
    "Discovery": 8,
    "Lateral Movement": 9,
    "Collection": 10,
    "Command and Control": 11,
    "Exfiltration": 12,
    "Impact": 13,
}

DEFAULT_PRIVILEGE_WEIGHTS = {
    "user": 2.0,
    "service": 4.0,
    "local_admin": 7.0,
    "domain_admin": 10.0,
}

DEFAULT_TAG_BONUSES = {
    "archive_created": 3.0,
    "browser_store": 3.0,
    "c2": 4.0,
    "cloud_storage": 2.0,
    "credential_access": 4.0,
    "credential_dumping": 5.0,
    "dns_tunneling": 4.0,
    "domain_controller": 4.0,
    "encoded_command": 2.0,
    "exfiltration": 6.0,
    "high_value_asset": 4.0,
    "lateral_movement": 4.0,
    "living_off_the_land": 2.0,
    "lsass_access": 3.0,
    "phishing": 3.0,
    "public_facing": 3.0,
    "rare_domain": 3.0,
    "rare_parent": 2.0,
    "scheduled_task": 2.0,
    "service_creation": 3.0,
    "web_shell": 5.0,
}

DEFAULT_BENIGN_CONTEXT_TAGS = [
    "authentication_noise",
    "backup_process",
    "compliance",
    "legacy_admin_tool",
    "patch_management",
    "scanner",
    "service_account",
]

DEFAULT_SLA_BY_PRIORITY = {
    Priority.P1.value: 15,
    Priority.P2.value: 60,
    Priority.P3.value: 240,
    Priority.P4.value: 480,
    Priority.SUPPRESSED.value: 1440,
}

PRIMARY_REASON_ORDER = [
    "行为风险",
    "ATT&CK 战术",
    "资产重要性",
    "权限暴露",
    "情报可信度",
    "检测可信度",
    "规则严重度",
    "证据密度",
    "重复触发补偿",
]


def build_default_policy() -> ScoringPolicy:
    return ScoringPolicy(
        tactic_weights=dict(DEFAULT_TACTIC_WEIGHTS),
        privilege_weights=dict(DEFAULT_PRIVILEGE_WEIGHTS),
        tag_bonuses=dict(DEFAULT_TAG_BONUSES),
        benign_context_tags=list(DEFAULT_BENIGN_CONTEXT_TAGS),
        sla_by_priority=dict(DEFAULT_SLA_BY_PRIORITY),
    )


class AlertScorer:
    def __init__(self, policy: ScoringPolicy | None = None) -> None:
        self.policy = policy or build_default_policy()

    def clamp_score(self, value: float) -> float:
        return round(max(0.0, min(100.0, value)), 1)

    def priority_for_alert(self, alert: ProcessedAlert) -> str:
        thresholds = self.policy.thresholds
        if alert.suppressed:
            return Priority.SUPPRESSED.value
        if alert.score >= thresholds.p1:
            return Priority.P1.value
        if alert.score >= thresholds.p2:
            return Priority.P2.value
        if alert.score >= thresholds.p3:
            return Priority.P3.value
        return Priority.P4.value

    def priority_for_case(self, score: float, tactics: list[str]) -> str:
        thresholds = self.policy.thresholds
        critical_tactics = {"Credential Access", "Command and Control", "Exfiltration", "Impact"}
        if score >= thresholds.p1 or (score >= thresholds.p1 - 5 and critical_tactics.intersection(tactics)):
            return Priority.P1.value
        if score >= thresholds.p2:
            return Priority.P2.value
        if score >= thresholds.p3:
            return Priority.P3.value
        return Priority.P4.value

    def build_triage_recommendation(self, alert: ProcessedAlert) -> str:
        if alert.suppressed:
            return "该告警已被重复折叠或良性上下文策略压制，无需进入人工研判队列。"
        if alert.priority == Priority.P1.value:
            return "立即升级到应急响应，保留易失性证据并隔离受影响资产。"
        if alert.priority == Priority.P2.value:
            return "分派给二线分析或威胁狩猎人员，补充溯源并准备遏制。"
        if alert.priority == Priority.P3.value:
            return "在当前班次内完成核查，关联更多端点、身份与网络证据。"
        return "进入常规研判队列，继续观察是否出现更多高风险上下文。"

    def build_case_actions(self, alerts: list[ProcessedAlert]) -> list[str]:
        tags = {tag for alert in alerts for tag in alert.tags}
        tactics = {alert.tactic for alert in alerts}
        actions: list[str] = []

        if "credential_dumping" in tags or "Credential Access" in tactics:
            actions.append("立即轮换暴露凭据，并重置与该案件相关的高权限会话。")
        if "web_shell" in tags:
            actions.append("先保全站点根目录和 Web 日志，再清除可疑脚本或后门文件。")
        if "lateral_movement" in tags or "Lateral Movement" in tactics:
            actions.append("排查远程服务创建、PsExec/WMI 轨迹以及横向认证路径。")
        if "c2" in tags or "Command and Control" in tactics:
            actions.append("封禁指挥控制地址，并保留 DNS、代理和出口流量证据。")
        if "exfiltration" in tags or "Exfiltration" in tactics or "cloud_storage" in tags:
            actions.append("中断外传通道，并保全已打包归档的数据副本以便取证。")
        if "domain_controller" in tags:
            actions.append("重点核查域控进程链和令牌使用情况，确认是否存在域级权限滥用。")
        if not actions:
            actions.append("继续补充端点、身份、网络和邮件侧证据后再决定是否关闭案件。")
        return actions[:4]

    def summarize_primary_reason(self, alert: ProcessedAlert) -> str:
        if alert.suppressed and alert.suppression_reasons:
            return alert.suppression_reasons[0]

        positives = [component for component in alert.score_components if component.points > 0]
        if not positives:
            return "当前证据较少，分值主要由基础规则项构成。"

        preferred = {
            component.label: component
            for component in positives
        }
        for label in PRIMARY_REASON_ORDER:
            if label in preferred:
                return f"{label}：{preferred[label].reason}"

        top_component = max(positives, key=lambda item: item.points)
        return f"{top_component.label}：{top_component.reason}"

    def score_alert(self, alert: ProcessedAlert) -> ProcessedAlert:
        components: list[ScoreComponent] = []

        def add_component(label: str, points: float, reason: str) -> None:
            components.append(ScoreComponent(label=label, points=round(points, 1), reason=reason))

        add_component("规则严重度", alert.severity * self.policy.severity_multiplier, f"规则严重度为 {alert.severity}/5。")
        add_component(
            "资产重要性",
            alert.asset_criticality * self.policy.asset_criticality_multiplier,
            f"目标资产重要性为 {alert.asset_criticality}/5。",
        )
        add_component(
            "ATT&CK 战术",
            self.policy.tactic_weights.get(alert.tactic, 6.0),
            f"{alert.tactic} 阶段通常与 APT 攻击推进高度相关。",
        )
        add_component(
            "情报可信度",
            alert.intel_confidence * self.policy.threat_intelligence_multiplier,
            f"外部或内部情报可信度为 {alert.intel_confidence}/100。",
        )
        add_component(
            "检测可信度",
            alert.sensor_confidence * self.policy.sensor_confidence_multiplier,
            f"检测器可信度为 {alert.sensor_confidence}/100。",
        )
        add_component(
            "权限暴露",
            self.policy.privilege_weights.get(alert.privilege_level, 3.0),
            f"当前主体权限级别为 {alert.privilege_level}。",
        )
        add_component(
            "证据密度",
            min(float(alert.evidence_count), self.policy.evidence_cap),
            f"共采集到 {alert.evidence_count} 条有效证据。",
        )

        tag_hits = [tag for tag in alert.tags if tag in self.policy.tag_bonuses]
        if tag_hits:
            tag_counter = Counter(tag_hits)
            tag_bonus = min(sum(self.policy.tag_bonuses[tag] for tag in tag_counter), self.policy.behavior_tag_bonus_limit)
            add_component(
                "行为风险",
                tag_bonus,
                f"命中了 {', '.join(sorted(tag_counter)[:4])} 等高风险行为标签。",
            )

        if alert.duplicate_count > 1:
            add_component(
                "重复触发补偿",
                min((alert.duplicate_count - 1) * self.policy.duplicate_bonus_multiplier, 6.0),
                f"已将 {alert.duplicate_count} 条近似重复告警折叠为一个研判对象。",
            )

        false_positive_penalty = alert.false_positive_likelihood * self.policy.false_positive_penalty_multiplier
        add_component(
            "误报扣分",
            -false_positive_penalty,
            f"历史误报概率为 {alert.false_positive_likelihood}/100。",
        )

        benign_tags = [tag for tag in alert.tags if tag in set(self.policy.benign_context_tags)]
        if benign_tags:
            add_component(
                "良性上下文扣分",
                -min(len(set(benign_tags)) * 2.5, 6.0),
                f"环境上下文显示其可能属于 {', '.join(sorted(set(benign_tags)))}。",
            )

        alert.score_components = components
        alert.score = self.clamp_score(sum(component.points for component in components))
        alert.priority = self.priority_for_alert(alert)
        alert.sla_minutes = self.policy.sla_by_priority.get(alert.priority, 480)
        alert.triage_recommendation = self.build_triage_recommendation(alert)
        alert.primary_reason = self.summarize_primary_reason(alert)
        alert.status = "suppressed" if alert.suppressed else "actionable"
        alert.workflow_status = "已抑制" if alert.suppressed else alert.workflow_status
        return alert
