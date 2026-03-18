from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.services.repository import AlertRepository, DEMO_DATA_PATH
from app.services.store import SystemStore


@pytest.fixture
def repository(tmp_path: Path) -> AlertRepository:
    data_path = tmp_path / "active_alerts.json"
    data_path.write_text(DEMO_DATA_PATH.read_text(encoding="utf-8"), encoding="utf-8")
    store = SystemStore(tmp_path / "system.db")
    return AlertRepository(data_path=data_path, store=store)


@pytest.fixture
def client(repository: AlertRepository) -> TestClient:
    return TestClient(create_app(repository))
