from __future__ import annotations

import csv
from datetime import datetime
import json
from io import StringIO
from pathlib import Path
from typing import Any

from pydantic import TypeAdapter

from app.services.engine import AlertAnalyticsEngine
from app.services.models import (
    AdHocAlertRequest,
    AlertRecord,
    CaseDetail,
    CaseSummary,
    DashboardPayload,
    DatasetUploadResponse,
    ProcessedAlert,
    ScoringPolicy,
    WorkflowUpdateRequest,
)
from app.services.store import SystemStore


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEMO_DATA_PATH = PROJECT_ROOT / "data" / "demo_alerts.json"
ACTIVE_DATA_PATH = PROJECT_ROOT / "data" / "active_alerts.json"


class AlertRepository:
    def __init__(self, data_path: Path | None = None, store: SystemStore | None = None) -> None:
        self.store = store or SystemStore()
        self.data_path = data_path or ACTIVE_DATA_PATH
        self.engine = AlertAnalyticsEngine(self.store.get_policy())
        self.alerts: list[ProcessedAlert] = []
        self.cases: list[CaseSummary] = []
        self.dashboard_payload: DashboardPayload | None = None
        self._ensure_active_dataset()
        self.reload()

    def _ensure_active_dataset(self) -> None:
        if not self.data_path.exists():
            self.reset_dataset()

    def _load_raw_alerts(self) -> list[AlertRecord]:
        raw_payload = json.loads(self.data_path.read_text(encoding="utf-8"))
        return TypeAdapter(list[AlertRecord]).validate_python(raw_payload)

    def _write_raw_alerts(self, alerts: list[AlertRecord]) -> None:
        payload = [alert.model_dump(mode="json") for alert in alerts]
        self.data_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    def _overlay_workflows(self) -> None:
        alert_states = self.store.get_alert_workflows()
        case_states = self.store.get_case_workflows()

        for alert in self.alerts:
            if alert.suppressed:
                alert.workflow_status = "已抑制"
            state = alert_states.get(alert.alert_id)
            if state:
                alert.workflow_status = str(state["workflow_status"])
                alert.workflow_owner = state["workflow_owner"]
                alert.workflow_note = str(state["workflow_note"] or "")
                alert.workflow_updated_by = state["workflow_updated_by"]
                if state["workflow_updated_at"]:
                    alert.workflow_updated_at = datetime.fromisoformat(str(state["workflow_updated_at"]))

        for case in self.cases:
            default_status = "待升级" if case.priority in {"P1", "P2"} else "待研判"
            case.workflow_status = default_status
            state = case_states.get(case.case_id)
            if state:
                case.workflow_status = str(state["workflow_status"])
                case.workflow_owner = state["workflow_owner"]
                case.workflow_note = str(state["workflow_note"] or "")
                case.workflow_updated_by = state["workflow_updated_by"]
                if state["workflow_updated_at"]:
                    case.workflow_updated_at = datetime.fromisoformat(str(state["workflow_updated_at"]))

    def _refresh_engine(self) -> None:
        self.engine = AlertAnalyticsEngine(self.store.get_policy())

    def reload(self) -> None:
        self._refresh_engine()
        raw_alerts = self._load_raw_alerts()
        self.alerts, self.cases, self.dashboard_payload = self.engine.process(raw_alerts)
        self._overlay_workflows()

    def dashboard(self) -> DashboardPayload:
        assert self.dashboard_payload is not None
        return self.dashboard_payload

    def list_alerts(self, include_suppressed: bool = True, priority: str | None = None) -> list[ProcessedAlert]:
        alerts = self.alerts if include_suppressed else [alert for alert in self.alerts if not alert.suppressed]
        if priority:
            alerts = [alert for alert in alerts if alert.priority == priority]
        return sorted(alerts, key=lambda item: (-item.score, item.timestamp, item.alert_id))

    def get_alert(self, alert_id: str) -> ProcessedAlert | None:
        return next((alert for alert in self.alerts if alert.alert_id == alert_id), None)

    def list_cases(self) -> list[CaseSummary]:
        return list(self.cases)

    def get_case_detail(self, case_id: str) -> CaseDetail | None:
        case = next((item for item in self.cases if item.case_id == case_id), None)
        if case is None:
            return None
        alerts = sorted(
            [alert for alert in self.alerts if alert.case_id == case_id],
            key=lambda item: (item.timestamp, -item.score, item.alert_id),
        )
        return CaseDetail(case=case, alerts=alerts)

    def get_policy(self) -> ScoringPolicy:
        return self.store.get_policy()

    def update_policy(self, policy: ScoringPolicy) -> None:
        self.store.save_policy(policy)
        self.reload()

    def score_ad_hoc(self, payload: AdHocAlertRequest) -> ProcessedAlert:
        record = AlertRecord(**payload.model_dump())
        return self.engine.score_single(record)

    def ingest_alert(self, payload: AdHocAlertRequest) -> ProcessedAlert:
        raw_alerts = self._load_raw_alerts()
        if any(alert.alert_id == payload.alert_id for alert in raw_alerts):
            raise ValueError(f"告警 ID {payload.alert_id} 已存在，请使用新的告警编号。")
        raw_alerts.append(AlertRecord(**payload.model_dump()))
        self._write_raw_alerts(raw_alerts)
        self.reload()
        alert = self.get_alert(payload.alert_id)
        assert alert is not None
        return alert

    def replace_dataset(self, filename: str, content: bytes) -> DatasetUploadResponse:
        records = self._parse_uploaded_dataset(filename, content)
        self._write_raw_alerts(records)
        self.reload()
        summary = self.dashboard().summary
        return DatasetUploadResponse(
            message=f"数据集已导入，共载入 {summary.total_alerts} 条告警。",
            total_alerts=summary.total_alerts,
            actionable_alerts=summary.actionable_alerts,
            suppressed_alerts=summary.suppressed_alerts,
        )

    def reset_dataset(self) -> DatasetUploadResponse:
        records = TypeAdapter(list[AlertRecord]).validate_python(
            json.loads(DEMO_DATA_PATH.read_text(encoding="utf-8"))
        )
        self._write_raw_alerts(records)
        self.reload()
        summary = self.dashboard().summary
        return DatasetUploadResponse(
            message="已恢复为内置演示数据集。",
            total_alerts=summary.total_alerts,
            actionable_alerts=summary.actionable_alerts,
            suppressed_alerts=summary.suppressed_alerts,
        )

    def update_alert_workflow(self, alert_id: str, payload: WorkflowUpdateRequest, actor: str) -> ProcessedAlert | None:
        alert = self.get_alert(alert_id)
        if alert is None:
            return None
        self.store.update_alert_workflow(alert_id, payload, actor)
        self.reload()
        return self.get_alert(alert_id)

    def update_case_workflow(self, case_id: str, payload: WorkflowUpdateRequest, actor: str) -> CaseSummary | None:
        case = next((item for item in self.cases if item.case_id == case_id), None)
        if case is None:
            return None
        self.store.update_case_workflow(case_id, payload, actor)
        self.reload()
        return next((item for item in self.cases if item.case_id == case_id), None)

    def alerts_csv(self) -> str:
        buffer = StringIO()
        writer = csv.writer(buffer)
        writer.writerow(
            [
                "alert_id",
                "timestamp",
                "priority",
                "score",
                "workflow_status",
                "host",
                "user",
                "tactic",
                "rule_name",
                "case_id",
                "primary_reason",
            ]
        )
        for alert in self.list_alerts():
            writer.writerow(
                [
                    alert.alert_id,
                    alert.timestamp.isoformat(),
                    alert.priority,
                    alert.score,
                    alert.workflow_status,
                    alert.host,
                    alert.user,
                    alert.tactic,
                    alert.rule_name,
                    alert.case_id or "",
                    alert.primary_reason,
                ]
            )
        return buffer.getvalue()

    def cases_csv(self) -> str:
        buffer = StringIO()
        writer = csv.writer(buffer)
        writer.writerow(
            [
                "case_id",
                "case_name",
                "priority",
                "score",
                "workflow_status",
                "recommended_owner",
                "alert_count",
                "hosts",
                "tactics",
                "storyline",
            ]
        )
        for case in self.cases:
            writer.writerow(
                [
                    case.case_id,
                    case.case_name,
                    case.priority,
                    case.score,
                    case.workflow_status,
                    case.recommended_owner,
                    case.alert_count,
                    ", ".join(case.hosts),
                    ", ".join(case.tactics),
                    case.storyline,
                ]
            )
        return buffer.getvalue()

    def _parse_uploaded_dataset(self, filename: str, content: bytes) -> list[AlertRecord]:
        suffix = Path(filename).suffix.lower()
        if suffix == ".json":
            payload = json.loads(content.decode("utf-8"))
            return TypeAdapter(list[AlertRecord]).validate_python(payload)

        if suffix == ".csv":
            rows = list(csv.DictReader(StringIO(content.decode("utf-8-sig"))))
            normalized: list[dict[str, Any]] = []
            for row in rows:
                tags = row.get("tags", "")
                normalized.append(
                    {
                        "alert_id": row["alert_id"],
                        "timestamp": row["timestamp"],
                        "source": row["source"],
                        "rule_name": row["rule_name"],
                        "tactic": row["tactic"],
                        "technique_id": row["technique_id"],
                        "technique_name": row["technique_name"],
                        "severity": row["severity"],
                        "host": row["host"],
                        "user": row["user"],
                        "src_ip": row["src_ip"],
                        "dest_ip": row.get("dest_ip") or None,
                        "asset_criticality": row["asset_criticality"],
                        "sensor_confidence": row["sensor_confidence"],
                        "intel_confidence": row["intel_confidence"],
                        "false_positive_likelihood": row["false_positive_likelihood"],
                        "privilege_level": row["privilege_level"],
                        "evidence_count": row["evidence_count"],
                        "tags": tags,
                        "indicator": row.get("indicator") or None,
                        "environment": row["environment"],
                        "business_unit": row["business_unit"],
                        "campaign": row.get("campaign") or None,
                        "description": row["description"],
                    }
                )
            return TypeAdapter(list[AlertRecord]).validate_python(normalized)

        raise ValueError("仅支持上传 JSON 或 CSV 数据集。")
