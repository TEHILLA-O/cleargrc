"""FastAPI application: dashboard and REST API."""

from __future__ import annotations

import csv
import io
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from cleargrc import __version__
from cleargrc.engine import current_status, run_scan
from cleargrc.frameworks.loader import get_framework, list_frameworks, load_mappings
from cleargrc.models import PolicyIn, RiskIn, VendorIn
from cleargrc.storage.db import get_session, init_db
from cleargrc.storage.export import build_report
from cleargrc.storage.repository import Repository

API_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(API_DIR / "templates"))


def _format_when(value: str | None) -> str:
    if not value:
        return "unset"
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return value
    return parsed.strftime("%d %b %Y")


templates.env.filters["when"] = _format_when


def create_app() -> FastAPI:
    init_db()
    app = FastAPI(
        title="ClearGRC",
        description="Open-source continuous compliance and GRC automation platform.",
        version=__version__,
    )
    app.mount("/static", StaticFiles(directory=str(API_DIR / "static")), name="static")

    @app.get("/favicon.ico")
    def favicon() -> Response:
        svg = (
            "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'>"
            "<rect width='32' height='32' rx='8' fill='#1f6fa8'/>"
            "<text x='16' y='21' text-anchor='middle' font-size='12' "
            "fill='white' font-family='sans-serif'>CG</text></svg>"
        )
        return Response(content=svg, media_type="image/svg+xml")

    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request) -> HTMLResponse:
        status = current_status()
        return templates.TemplateResponse(
            request,
            "dashboard.html",
            {"status": status, "version": __version__},
        )

    @app.get("/api/v1/status")
    def api_status() -> dict[str, Any]:
        return current_status()

    @app.get("/api/v1/frameworks")
    def api_frameworks() -> dict[str, Any]:
        return {
            "frameworks": [
                {
                    "id": item.id,
                    "name": item.name,
                    "version": item.version,
                    "description": item.description,
                    "control_count": len(item.controls),
                    "controls": [control.model_dump() for control in item.controls],
                }
                for item in list_frameworks()
            ],
            "mappings": [item.model_dump() for item in load_mappings()],
        }

    @app.get("/api/v1/frameworks/{framework_id}")
    def api_framework(framework_id: str) -> dict[str, Any]:
        try:
            framework = get_framework(framework_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        status = current_status()
        scored = next((item for item in status["frameworks"] if item["id"] == framework_id), None)
        return {
            "id": framework.id,
            "name": framework.name,
            "version": framework.version,
            "description": framework.description,
            "controls": [control.model_dump() for control in framework.controls],
            "status": scored,
        }

    @app.post("/api/v1/checks/run")
    def api_run_checks(payload: dict[str, Any] | None = None) -> dict[str, Any]:
        suites = None
        if payload and payload.get("suites"):
            suites = list(payload["suites"])
        return run_scan(suites=suites)

    @app.get("/api/v1/evidence")
    def api_evidence(limit: int = Query(200, ge=1, le=1000)) -> dict[str, Any]:
        with get_session() as session:
            repo = Repository(session)
            items = []
            for snapshot in repo.list_evidence(limit=limit):
                items.append(
                    {
                        "id": snapshot.id,
                        "check_id": snapshot.check_id,
                        "sha256": snapshot.sha256,
                        "verified": repo.verify_snapshot(snapshot),
                        "created_at": snapshot.created_at.isoformat(),
                    }
                )
            return {"evidence": items}

    @app.get("/api/v1/risks")
    def api_list_risks() -> dict[str, Any]:
        with get_session() as session:
            repo = Repository(session)
            return {"risks": [repo.risk_to_dict(item) for item in repo.list_risks()]}

    @app.post("/api/v1/risks")
    def api_create_risk(data: RiskIn) -> dict[str, Any]:
        with get_session() as session:
            repo = Repository(session)
            return repo.risk_to_dict(repo.create_risk(data))

    @app.put("/api/v1/risks/{risk_id}")
    def api_update_risk(risk_id: int, data: RiskIn) -> dict[str, Any]:
        with get_session() as session:
            repo = Repository(session)
            risk = repo.update_risk(risk_id, data)
            if risk is None:
                raise HTTPException(status_code=404, detail="Risk not found")
            return repo.risk_to_dict(risk)

    @app.delete("/api/v1/risks/{risk_id}")
    def api_delete_risk(risk_id: int) -> dict[str, Any]:
        with get_session() as session:
            if not Repository(session).delete_risk(risk_id):
                raise HTTPException(status_code=404, detail="Risk not found")
            return {"deleted": risk_id}

    @app.get("/api/v1/vendors")
    def api_list_vendors() -> dict[str, Any]:
        with get_session() as session:
            repo = Repository(session)
            return {"vendors": [repo.vendor_to_dict(item) for item in repo.list_vendors()]}

    @app.post("/api/v1/vendors")
    def api_create_vendor(data: VendorIn) -> dict[str, Any]:
        with get_session() as session:
            repo = Repository(session)
            return repo.vendor_to_dict(repo.create_vendor(data))

    @app.put("/api/v1/vendors/{vendor_id}")
    def api_update_vendor(vendor_id: int, data: VendorIn) -> dict[str, Any]:
        with get_session() as session:
            repo = Repository(session)
            vendor = repo.update_vendor(vendor_id, data)
            if vendor is None:
                raise HTTPException(status_code=404, detail="Vendor not found")
            return repo.vendor_to_dict(vendor)

    @app.delete("/api/v1/vendors/{vendor_id}")
    def api_delete_vendor(vendor_id: int) -> dict[str, Any]:
        with get_session() as session:
            if not Repository(session).delete_vendor(vendor_id):
                raise HTTPException(status_code=404, detail="Vendor not found")
            return {"deleted": vendor_id}

    @app.get("/api/v1/policies")
    def api_list_policies() -> dict[str, Any]:
        with get_session() as session:
            repo = Repository(session)
            return {"policies": [repo.policy_to_dict(item) for item in repo.list_policies()]}

    @app.post("/api/v1/policies")
    def api_create_policy(data: PolicyIn) -> dict[str, Any]:
        with get_session() as session:
            repo = Repository(session)
            policy = repo.create_policy(data)
            loaded = repo.get_policy(policy.id)
            assert loaded is not None
            return repo.policy_to_dict(loaded)

    @app.put("/api/v1/policies/{policy_id}")
    def api_update_policy(policy_id: int, data: PolicyIn) -> dict[str, Any]:
        with get_session() as session:
            repo = Repository(session)
            policy = repo.update_policy(policy_id, data)
            if policy is None:
                raise HTTPException(status_code=404, detail="Policy not found")
            loaded = repo.get_policy(policy_id)
            assert loaded is not None
            return repo.policy_to_dict(loaded)

    @app.delete("/api/v1/policies/{policy_id}")
    def api_delete_policy(policy_id: int) -> dict[str, Any]:
        with get_session() as session:
            if not Repository(session).delete_policy(policy_id):
                raise HTTPException(status_code=404, detail="Policy not found")
            return {"deleted": policy_id}

    @app.get("/api/v1/export.json")
    def api_export_json(framework: str | None = None) -> JSONResponse:
        return JSONResponse(
            build_report(framework),
            headers={"Content-Disposition": "attachment; filename=cleargrc-report.json"},
        )

    @app.get("/api/v1/export.csv")
    def api_export_csv(framework: str | None = None) -> StreamingResponse:
        report = build_report(framework)
        buffer = io.StringIO()
        writer = csv.DictWriter(
            buffer,
            fieldnames=["check_id", "status", "title", "message", "evidence_sha256", "timestamp"],
        )
        writer.writeheader()
        for item in report["checks"]:
            writer.writerow({key: item.get(key, "") for key in writer.fieldnames})
        buffer.seek(0)
        return StreamingResponse(
            iter([buffer.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=cleargrc-checks.csv"},
        )

    return app
