from __future__ import annotations

from io import BytesIO

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from fastapi.responses import StreamingResponse

from app.services.models import (
    AdHocAlertRequest,
    CaseDetail,
    CaseSummary,
    DashboardPayload,
    DashboardSummary,
    DatasetUploadResponse,
    LoginRequest,
    LoginResponse,
    OperationResponse,
    PolicySummary,
    ProcessedAlert,
    ScoringPolicy,
    UserProfile,
    WorkflowUpdateRequest,
)
from app.services.repository import AlertRepository


router = APIRouter()


def get_repository(request: Request) -> AlertRepository:
    return request.app.state.repository


def get_current_user(request: Request, repository: AlertRepository) -> UserProfile | None:
    username = request.session.get("username")
    if not username:
        return None
    return repository.store.get_user(username)


def require_user(request: Request, repository: AlertRepository = Depends(get_repository)) -> UserProfile:
    user = get_current_user(request, repository)
    if user is None:
        raise HTTPException(status_code=401, detail="请先登录后再执行该操作。")
    return user


def require_admin(user: UserProfile = Depends(require_user)) -> UserProfile:
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="只有管理员可以执行该操作。")
    return user


@router.post("/auth/login", response_model=LoginResponse)
def login(
    payload: LoginRequest,
    request: Request,
    repository: AlertRepository = Depends(get_repository),
) -> LoginResponse:
    user = repository.store.authenticate(payload.username, payload.password)
    if user is None:
        raise HTTPException(status_code=401, detail="用户名或密码错误。")
    request.session["username"] = user.username
    return LoginResponse(authenticated=True, user=user, message="登录成功。")


@router.post("/auth/logout", response_model=OperationResponse)
def logout(request: Request) -> OperationResponse:
    request.session.clear()
    return OperationResponse(message="已退出登录。")


@router.get("/auth/me", response_model=LoginResponse)
def me(request: Request, repository: AlertRepository = Depends(get_repository)) -> LoginResponse:
    user = get_current_user(request, repository)
    return LoginResponse(authenticated=user is not None, user=user, message="当前会话信息。")


@router.get("/healthz")
def healthz(repository: AlertRepository = Depends(get_repository)) -> dict[str, object]:
    dashboard = repository.dashboard()
    return {
        "status": "ok",
        "total_alerts": dashboard.summary.total_alerts,
        "generated_at": dashboard.generated_at.isoformat(),
    }


@router.get("/dashboard", response_model=DashboardPayload)
def dashboard(repository: AlertRepository = Depends(get_repository)) -> DashboardPayload:
    return repository.dashboard()


@router.get("/summary", response_model=DashboardSummary)
def summary(repository: AlertRepository = Depends(get_repository)) -> DashboardSummary:
    return repository.dashboard().summary


@router.get("/alerts", response_model=list[ProcessedAlert])
def alerts(
    include_suppressed: bool = True,
    priority: str | None = None,
    repository: AlertRepository = Depends(get_repository),
) -> list[ProcessedAlert]:
    return repository.list_alerts(include_suppressed=include_suppressed, priority=priority)


@router.post("/alerts/ingest", response_model=ProcessedAlert)
def ingest_alert(
    payload: AdHocAlertRequest,
    repository: AlertRepository = Depends(get_repository),
    user: UserProfile = Depends(require_user),
) -> ProcessedAlert:
    try:
        return repository.ingest_alert(payload)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.patch("/alerts/{alert_id}/workflow", response_model=ProcessedAlert)
def update_alert_workflow(
    alert_id: str,
    payload: WorkflowUpdateRequest,
    repository: AlertRepository = Depends(get_repository),
    user: UserProfile = Depends(require_user),
) -> ProcessedAlert:
    alert = repository.update_alert_workflow(alert_id, payload, user.display_name)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"未找到告警 {alert_id}。")
    return alert


@router.get("/alerts/{alert_id}", response_model=ProcessedAlert)
def alert_detail(alert_id: str, repository: AlertRepository = Depends(get_repository)) -> ProcessedAlert:
    alert = repository.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"未找到告警 {alert_id}。")
    return alert


@router.get("/cases", response_model=list[CaseSummary])
def cases(repository: AlertRepository = Depends(get_repository)) -> list[CaseSummary]:
    return repository.list_cases()


@router.get("/cases/{case_id}", response_model=CaseDetail)
def case_detail(case_id: str, repository: AlertRepository = Depends(get_repository)) -> CaseDetail:
    detail = repository.get_case_detail(case_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"未找到案件 {case_id}。")
    return detail


@router.patch("/cases/{case_id}/workflow", response_model=CaseSummary)
def update_case_workflow(
    case_id: str,
    payload: WorkflowUpdateRequest,
    repository: AlertRepository = Depends(get_repository),
    user: UserProfile = Depends(require_user),
) -> CaseSummary:
    case = repository.update_case_workflow(case_id, payload, user.display_name)
    if case is None:
        raise HTTPException(status_code=404, detail=f"未找到案件 {case_id}。")
    return case


@router.post("/score", response_model=ProcessedAlert)
def score(payload: AdHocAlertRequest, repository: AlertRepository = Depends(get_repository)) -> ProcessedAlert:
    return repository.score_ad_hoc(payload)


@router.get("/policy", response_model=PolicySummary)
def get_policy(
    repository: AlertRepository = Depends(get_repository),
    user: UserProfile = Depends(require_user),
) -> PolicySummary:
    return PolicySummary(policy=repository.get_policy(), message="当前评分策略。")


@router.put("/policy", response_model=PolicySummary)
def update_policy(
    payload: ScoringPolicy,
    repository: AlertRepository = Depends(get_repository),
    user: UserProfile = Depends(require_admin),
) -> PolicySummary:
    repository.update_policy(payload)
    return PolicySummary(policy=repository.get_policy(), message="评分策略已更新并重新生效。")


@router.post("/datasets/upload", response_model=DatasetUploadResponse)
async def upload_dataset(
    file: UploadFile = File(...),
    repository: AlertRepository = Depends(get_repository),
    user: UserProfile = Depends(require_admin),
) -> DatasetUploadResponse:
    if not file.filename:
        raise HTTPException(status_code=400, detail="请上传 JSON 或 CSV 文件。")
    content = await file.read()
    try:
        return repository.replace_dataset(file.filename, content)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/datasets/reset", response_model=DatasetUploadResponse)
def reset_dataset(
    repository: AlertRepository = Depends(get_repository),
    user: UserProfile = Depends(require_admin),
) -> DatasetUploadResponse:
    return repository.reset_dataset()


@router.post("/reload", response_model=OperationResponse)
def reload_data(
    repository: AlertRepository = Depends(get_repository),
    user: UserProfile = Depends(require_admin),
) -> OperationResponse:
    repository.reload()
    return OperationResponse(message="数据已重新加载。")


@router.get("/reports/alerts.csv")
def export_alerts_csv(repository: AlertRepository = Depends(get_repository)) -> StreamingResponse:
    content = repository.alerts_csv().encode("utf-8")
    return StreamingResponse(
        BytesIO(content),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="alerts_report.csv"'},
    )


@router.get("/reports/cases.csv")
def export_cases_csv(repository: AlertRepository = Depends(get_repository)) -> StreamingResponse:
    content = repository.cases_csv().encode("utf-8")
    return StreamingResponse(
        BytesIO(content),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="cases_report.csv"'},
    )
