from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware
from starlette import status
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.api.routes import router as api_router
from app.services.repository import AlertRepository
from app.services.models import UserProfile


APP_ROOT = Path(__file__).resolve().parent
TEMPLATE_DIR = APP_ROOT / "templates"
STATIC_DIR = APP_ROOT / "web" / "static"


def get_session_user(request: Request, repository: AlertRepository) -> UserProfile | None:
    username = request.session.get("username")
    if not username:
        return None
    return repository.store.get_user(username)


def normalize_next_path(next_path: str | None) -> str:
    if not next_path:
        return "/console"
    if not next_path.startswith("/") or next_path.startswith("//"):
        return "/console"
    return next_path


def create_app(repository: AlertRepository | None = None) -> FastAPI:
    app = FastAPI(
        title="面向 APT 的告警降噪与优先级评分系统",
        description="支持告警压降、可解释评分、案件关联、数据上传、策略配置和处置流转的中文交互系统。",
        version="2.0.0",
    )
    app.add_middleware(SessionMiddleware, secret_key="apt-alert-demo-secret", same_site="lax")
    app.state.repository = repository or AlertRepository()
    app.include_router(api_router, prefix="/api", tags=["分析接口"])
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    templates = Jinja2Templates(directory=TEMPLATE_DIR)

    @app.get("/", response_model=None)
    async def root(request: Request) -> RedirectResponse:
        current_user = get_session_user(request, app.state.repository)
        target = "/console" if current_user else "/login"
        return RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER)

    @app.get("/login", response_class=HTMLResponse, response_model=None)
    async def login_page(request: Request, next: str | None = None):
        next_path = normalize_next_path(next)
        current_user = get_session_user(request, app.state.repository)
        if current_user:
            return RedirectResponse(next_path, status_code=status.HTTP_303_SEE_OTHER)
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "next_path": next_path,
                "error_message": "",
            },
        )

    @app.post("/login", response_class=HTMLResponse, response_model=None)
    async def login_submit(
        request: Request,
        username: str = Form(...),
        password: str = Form(...),
        next_path: str = Form("/console"),
    ):
        target = normalize_next_path(next_path)
        user = app.state.repository.store.authenticate(username, password)
        if user is None:
            return templates.TemplateResponse(
                request,
                "login.html",
                {
                    "next_path": target,
                    "error_message": "用户名或密码错误，请重试。",
                },
                status_code=status.HTTP_401_UNAUTHORIZED,
            )

        request.session["username"] = user.username
        return RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER)

    @app.get("/logout", response_model=None)
    async def logout_page(request: Request) -> RedirectResponse:
        request.session.clear()
        return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)

    @app.get("/console", response_class=HTMLResponse, response_model=None)
    async def console(request: Request):
        current_user = get_session_user(request, app.state.repository)
        if current_user is None:
            return RedirectResponse("/login?next=/console", status_code=status.HTTP_303_SEE_OTHER)
        payload = app.state.repository.dashboard().model_dump(mode="json")
        return templates.TemplateResponse(
            request,
            "index.html",
            {
                "payload_json": json.dumps(payload, ensure_ascii=False),
                "current_user_json": json.dumps(current_user.model_dump(mode="json"), ensure_ascii=False),
            },
        )

    return app


app = create_app()
