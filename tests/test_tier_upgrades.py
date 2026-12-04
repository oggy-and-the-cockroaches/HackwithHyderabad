"""Tests for Tier 1-2 upgrades: file editor save, demo project, health LLM mode, and offline patch fallback."""

from fastapi.testclient import TestClient

from backend.main import app
from backend.database import schema as db_schema
from backend.services.llm import GemmaProvider
from backend.services.remediation import RemediationService


def test_file_update_json_body(tmp_path, monkeypatch):
    db_path = str(tmp_path / "test.db")
    projects_dir = str(tmp_path / "projects")
    monkeypatch.setenv("SHIPCHECK_DB_PATH", db_path)
    monkeypatch.setenv("SHIPCHECK_PROJECTS_DIR", projects_dir)
    db_schema.DATABASE_PATH = db_path
    db_schema.init_db()

    client = TestClient(app)
    resp = client.post("/api/projects", json={"name": "EditorTest"})
    assert resp.status_code == 200
    project_id = resp.json()["id"]

    put_resp = client.put(
        f"/api/projects/{project_id}/files/app.py",
        json={"content": "print('updated')\n"},
    )
    assert put_resp.status_code == 200
    assert put_resp.json()["saved"] is True

    get_resp = client.get(f"/api/projects/{project_id}/files/app.py")
    assert get_resp.status_code == 200
    assert get_resp.json()["content"] == "print('updated')\n"


def test_demo_project_and_health_endpoint(tmp_path, monkeypatch):
    db_path = str(tmp_path / "test.db")
    projects_dir = str(tmp_path / "projects")
    monkeypatch.setenv("SHIPCHECK_DB_PATH", db_path)
    monkeypatch.setenv("SHIPCHECK_PROJECTS_DIR", projects_dir)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GEMMA_API_KEY", raising=False)
    monkeypatch.delenv("GEMMA_ENDPOINT", raising=False)
    db_schema.DATABASE_PATH = db_path
    db_schema.init_db()

    client = TestClient(app)

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "healthy"
    assert health.json()["llm_mode"] in ("live", "fallback")

    demo = client.post("/api/projects/demo")
    assert demo.status_code == 200
    data = demo.json()
    assert data["files_copied"] >= 1
    assert "id" in data

    rem = client.get(f"/api/remediation/project/{data['id']}")
    assert rem.status_code == 200
    assert rem.json()["proposals"] == []
    assert rem.json()["verifications"] == []


def test_deterministic_patch_fallback_applies_cleanly(tmp_path, monkeypatch):
    db_path = str(tmp_path / "test.db")
    projects_dir = str(tmp_path / "projects")
    monkeypatch.setenv("SHIPCHECK_DB_PATH", db_path)
    monkeypatch.setenv("SHIPCHECK_PROJECTS_DIR", projects_dir)
    db_schema.DATABASE_PATH = db_path
    db_schema.init_db()

    proj_dir = db_schema.get_project_dir("proj-fallback")
    proj_dir.mkdir(parents=True, exist_ok=True)
    target = proj_dir / "config.py"
    target.write_text("APP_NAME = 'demo'\nDEBUG = True\n", encoding="utf-8")

    provider = GemmaProvider(api_key="", endpoint="")
    assert provider.is_configured() is False

    proposal = provider._build_deterministic_patch_fallback(
        {
            "id": "f-1",
            "title": "Debug Mode Enabled",
            "file_path": "config.py",
            "line_number": 2,
            "description": "DEBUG=True exposes stack traces",
        },
        "1: APP_NAME = 'demo'\n2: DEBUG = True",
    )
    assert "-DEBUG = True" in proposal["patch_diff"]
    assert "+DEBUG = False" in proposal["patch_diff"]

    service = RemediationService("proj-fallback")
    ok, err = service._apply_patch_to_workspace(proj_dir, "config.py", proposal["patch_diff"])
    assert ok is True, err
    assert "DEBUG = False" in target.read_text(encoding="utf-8")
