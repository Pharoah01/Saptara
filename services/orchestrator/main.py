"""
Security Testing Orchestrator Microservice
Fixed pipeline: Scanner → Simulator → Validator (always sequential)
Scanner finds vulnerabilities, Simulator exploits them, Validator confirms defences.
"""

import asyncio
import os
import time
import uuid
from datetime import datetime
from shared.utils.timezone import now_ist
from typing import Any, Dict, List, Optional

import httpx
from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from prometheus_client import generate_latest, CONTENT_TYPE_LATEST
from pydantic import BaseModel

import sys
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..'))

from shared.models import ScanConfig
from shared.utils import (
    get_logger,
    discover_tools,
    compute_vapt_summary,
    build_vapt_advisory_program,
    generate_html_report,
    generate_markdown_report,
    generate_sarif_report,
)
from shared.auth import verify_api_key
from shared.security import apply_security_middleware
from sqlalchemy import select, update
from shared.db import init_db, AsyncSessionLocal, ScanJobRow
from shared import metrics as m

logger = get_logger(__name__)

app = FastAPI(
    title="Security Testing Orchestrator",
    description="Coordinates all security testing microservices",
    version="2.0.0",
)
apply_security_middleware(app)

SERVICES = {
    "scanner":   os.getenv("SCANNER_URL",   "http://scanner:8001"),
    "validator": os.getenv("VALIDATOR_URL", "http://validator:8002"),
    "simulator": os.getenv("SIMULATOR_URL", "http://simulator:8003"),
}

PIPELINE = ["scanner", "simulator", "validator"]

orchestration_cache: Dict[str, Dict[str, Any]] = {}


@app.on_event("startup")
async def startup():
    await init_db()
    await _reload_cache_from_db()


async def _reload_cache_from_db():
    """Restore orchestration records from DB into memory on startup."""
    try:
        async with AsyncSessionLocal() as session:
            result = await session.execute(
                select(ScanJobRow).where(ScanJobRow.service_name == "orchestrator")
            )
            rows = result.scalars().all()
            for row in rows:
                status = row.status if row.status != "running" else "interrupted"
                orchestration_cache[row.scan_id] = {
                    "orchestration_id": row.scan_id,
                    "config": row.config or {},
                    "status": status,
                    "progress": row.progress or 0.0,
                    "current_stage": (row.config or {}).get("current_stage", ""),
                    "service_results": row.service_results or {},
                    "started_at": row.started_at,
                    "completed_at": row.completed_at,
                    "error": row.error,
                }
            logger.info(f"Restored {len(rows)} orchestration records from DB")
    except Exception as e:
        logger.warning(f"Could not restore cache from DB: {e}")


#--- Prometheus ---

@app.get("/metrics", include_in_schema=False)
async def metrics():
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


#--- Models ---

class OrchestrationRequest(BaseModel):
    config: ScanConfig


class OrchestrationResponse(BaseModel):
    orchestration_id: str
    status: str
    message: str
    pipeline: List[str]
    started_at: datetime


#--- Public ---

@app.get("/")
async def root():
    return {"service": "Security Testing Orchestrator", "status": "healthy", "version": "2.0.0"}


@app.get("/health")
async def health_check():
    service_health = {}
    async with httpx.AsyncClient() as client:
        for name, url in SERVICES.items():
            try:
                r = await client.get(f"{url}/health", timeout=5.0)
                service_health[name] = {
                    "status": "healthy" if r.status_code == 200 else "unhealthy",
                    "response_time": r.elapsed.total_seconds(),
                }
            except Exception as e:
                service_health[name] = {"status": "unreachable", "error": str(e)}

    overall = "healthy" if all(s["status"] == "healthy" for s in service_health.values()) else "degraded"
    return {
        "status": overall,
        "timestamp": now_ist().isoformat(),
        "service": "orchestrator",
        "version": "2.0.0",
        "services": service_health,
    }


@app.get("/tools", dependencies=[Depends(verify_api_key)])
async def list_available_tools():
    """Return real security tools and APIs reported by the Scanner service."""
    api_key = os.getenv("API_KEYS", "saptara-dev-key-change-me").split(",")[0].strip()
    try:
        async with httpx.AsyncClient() as client:
            r = await client.get(
                f"{SERVICES['scanner']}/tools",
                headers={"X-API-Key": api_key},
                timeout=5.0,
            )
            if r.status_code == 200:
                return r.json()
    except Exception:
        pass
    return {"tools": discover_tools()}


#--- Protected ---

@app.post("/orchestrate", response_model=OrchestrationResponse, dependencies=[Depends(verify_api_key)])
async def start_orchestration(request: OrchestrationRequest, background_tasks: BackgroundTasks):
    orchestration_id = str(uuid.uuid4())
    now = now_ist()

    orchestration_cache[orchestration_id] = {
        "orchestration_id": orchestration_id,
        "config": request.config.dict(),
        "status": "running",
        "progress": 0.0,
        "current_stage": "scanner",
        "current_task": "Initializing scanner",
        "live_stats": {"tests_run": 0, "vulns_found": 0},
        "live_events": [f"[{now.strftime('%H:%M:%S')}] Pipeline accepted for {request.config.target_url}"],
        "service_results": {},
        "started_at": now,
        "completed_at": None,
        "error": None,
    }

    m.scans_total.labels(service="orchestrator").inc()
    m.active_scans.labels(service="orchestrator").inc()
    background_tasks.add_task(execute_pipeline, orchestration_id, request)
    logger.info(f"Started orchestration {orchestration_id} for {request.config.target_url}")

    return OrchestrationResponse(
        orchestration_id=orchestration_id,
        status="running",
        message="Pipeline started: Scanner → Simulator → Validator",
        pipeline=PIPELINE,
        started_at=now,
    )


@app.get("/orchestration/{orchestration_id}/status", dependencies=[Depends(verify_api_key)])
async def get_orchestration_status(orchestration_id: str):
    if orchestration_id not in orchestration_cache:
        raise HTTPException(status_code=404, detail="Orchestration not found")
    return orchestration_cache[orchestration_id]


@app.get("/orchestration/{orchestration_id}/results", dependencies=[Depends(verify_api_key)])
async def get_orchestration_results(orchestration_id: str):
    if orchestration_id not in orchestration_cache:
        raise HTTPException(status_code=404, detail="Orchestration not found")
    rec = orchestration_cache[orchestration_id]
    return {
        **rec,
        "vapt_summary": compute_vapt_summary(rec),
        "advisory_program": build_vapt_advisory_program(rec),
    }


@app.get("/orchestration/{orchestration_id}/advisory", dependencies=[Depends(verify_api_key)])
async def get_orchestration_advisory(orchestration_id: str):
    if orchestration_id not in orchestration_cache:
        raise HTTPException(status_code=404, detail="Orchestration not found")
    rec = orchestration_cache[orchestration_id]
    return build_vapt_advisory_program(rec)


@app.get("/orchestration/{orchestration_id}/report", dependencies=[Depends(verify_api_key)])
async def get_orchestration_report(
    orchestration_id: str,
    format: str = Query("html", pattern="^(html|markdown|sarif|json)$"),
):
    if orchestration_id not in orchestration_cache:
        raise HTTPException(status_code=404, detail="Orchestration not found")
    rec = orchestration_cache[orchestration_id]
    if format == "html":
        return HTMLResponse(content=generate_html_report(rec))
    if format == "markdown":
        return PlainTextResponse(content=generate_markdown_report(rec), media_type="text/markdown")
    if format == "sarif":
        return JSONResponse(content=generate_sarif_report(rec))
    return JSONResponse(content={
        **rec,
        "vapt_summary": compute_vapt_summary(rec),
        "advisory_program": build_vapt_advisory_program(rec),
    })


@app.delete("/orchestration/{orchestration_id}", dependencies=[Depends(verify_api_key)])
async def cancel_orchestration(orchestration_id: str):
    if orchestration_id not in orchestration_cache:
        raise HTTPException(status_code=404, detail="Orchestration not found")
    rec = orchestration_cache[orchestration_id]
    if rec["status"] == "running":
        rec["status"] = "cancelled"
        rec["completed_at"] = now_ist()
        m.active_scans.labels(service="orchestrator").dec()
    return {"message": f"Orchestration {orchestration_id} cancelled", "status": rec["status"]}


@app.get("/orchestration", dependencies=[Depends(verify_api_key)])
async def list_orchestrations():
    return {"orchestrations": [
        {
            "orchestration_id": oid,
            "config": rec.get("config", {}),
            "status": rec["status"],
            "progress": rec.get("progress", 0),
            "current_stage": rec.get("current_stage", ""),
            "started_at": rec.get("started_at"),
            "completed_at": rec.get("completed_at"),
        }
        for oid, rec in orchestration_cache.items()
    ]}


@app.get("/services", dependencies=[Depends(verify_api_key)])
async def list_services():
    service_status = {}
    async with httpx.AsyncClient() as client:
        for name, url in SERVICES.items():
            try:
                r = await client.get(f"{url}/health", timeout=5.0)
                service_status[name] = {
                    "url": url,
                    "status": "healthy" if r.status_code == 200 else "unhealthy",
                    "response_time": r.elapsed.total_seconds(),
                }
            except Exception as e:
                service_status[name] = {"url": url, "status": "unreachable", "error": str(e)}
    return {"services": service_status}


#--- Pipeline execution ---

async def execute_pipeline(orchestration_id: str, request: OrchestrationRequest):
    """
    Run the three-stage pipeline sequentially.
    - Stage 1 (Scanner):   discovers vulnerabilities
    - Stage 2 (Simulator): receives scanner findings and attempts exploitation
    - Stage 3 (Validator): confirms which defences are in place
    Results of every stage are persisted to DB before the next stage starts.
    """
    rec = orchestration_cache[orchestration_id]
    start = time.time()
    api_key = os.getenv("API_KEYS", "saptara-dev-key-change-me").split(",")[0].strip()
    headers = {"X-API-Key": api_key}

    async with AsyncSessionLocal() as session:
        job = ScanJobRow(
            scan_id=orchestration_id,
            service_name="orchestrator",
            target_url=request.config.target_url,
            status="running",
            progress=0.0,
            config=request.config.dict(),
        )
        session.add(job)
        await session.commit()

    def _make_stage_cb(base_pct: float, span_pct: float, stage_label: str):
        seen_events: set = set()
        stage_tests = 0
        stage_vulns = 0

        def _on_stage(status_data: dict):
            nonlocal stage_tests, stage_vulns
            sp = float(status_data.get("progress") or 0.0)
            rec["progress"] = round(min(base_pct + (sp / 100.0) * span_pct, base_pct + span_pct), 1)
            task = status_data.get("current_task")
            if task:
                rec["current_task"] = task
            stage_tests = int(status_data.get("tests_run") or status_data.get("results_count") or stage_tests)
            stage_vulns = int(status_data.get("vulnerabilities_found") or stage_vulns)
            prev_tests = sum(
                len((v.get("results") or {}).get("results") or [])
                for v in rec["service_results"].values()
            )
            prev_vulns = sum(
                sum(1 for r in ((v.get("results") or {}).get("results") or []) if r.get("status") in ("vulnerable", "failed"))
                for v in rec["service_results"].values()
            )
            rec["live_stats"] = {
                "tests_run": prev_tests + stage_tests,
                "vulns_found": prev_vulns + stage_vulns,
            }
            live_events = rec.setdefault("live_events", [])
            for evt in status_data.get("events") or []:
                if evt not in seen_events:
                    seen_events.add(evt)
                    live_events.append(evt)
            if len(live_events) > 80:
                del live_events[:-80]

        return _on_stage

    try:
        #--- Stage 1: Scanner ---
        rec["current_stage"] = "scanner"
        rec["current_task"] = "Starting scanner"
        rec["progress"] = 1.0
        logger.info(f"[{orchestration_id}] Stage 1/3 — Scanner")

        scanner_result = await _run_service(
            "scanner", request.config, headers,
            extra_body={},
            on_status=_make_stage_cb(0.0, 33.0, "scanner"),
        )
        rec["service_results"]["scanner"] = scanner_result
        rec["progress"] = 33.0
        await _persist_progress(orchestration_id, rec)

        # CRITICAL: Hard stop if scanner failed so simulator/validator do not run blind.
        if scanner_result.get("status") == "failed":
            scanner_error = (
                scanner_result.get("results", {}).get("error")
                or "Scanner stage failed — check scanner logs"
            )
            raise RuntimeError(f"Scanner failed: {scanner_error}")

        scanner_findings = _extract_vulnerabilities(scanner_result)
        logger.info(
            f"[{orchestration_id}] Scanner done — "
            f"{len(scanner_findings)} vulnerabilities found"
        )

        #--- Stage 2: Simulator ---
        rec["current_stage"] = "simulator"
        rec["current_task"] = "Starting simulator"
        logger.info(f"[{orchestration_id}] Stage 2/3 — Simulator")

        scenarios = _findings_to_scenarios(scanner_findings)
        simulator_result = await _run_service(
            "simulator", request.config, headers,
            extra_body={"attack_scenarios": scenarios},
            on_status=_make_stage_cb(33.0, 33.0, "simulator"),
        )
        rec["service_results"]["simulator"] = simulator_result
        rec["progress"] = 66.0
        await _persist_progress(orchestration_id, rec)
        logger.info(f"[{orchestration_id}] Simulator done")

        #--- Stage 3: Validator ---
        rec["current_stage"] = "validator"
        rec["current_task"] = "Starting validator"
        logger.info(f"[{orchestration_id}] Stage 3/3 — Validator")

        validator_result = await _run_service(
            "validator", request.config, headers,
            extra_body={},
            on_status=_make_stage_cb(66.0, 34.0, "validator"),
        )
        rec["service_results"]["validator"] = validator_result
        rec["progress"] = 100.0
        rec["current_task"] = "Completed"
        logger.info(f"[{orchestration_id}] Validator done")

        #--- Finalise ---
        rec["status"] = "completed"
        rec["current_stage"] = "done"
        rec["completed_at"] = now_ist()

        async with AsyncSessionLocal() as session:
            await session.execute(
                update(ScanJobRow)
                .where(ScanJobRow.scan_id == orchestration_id)
                .values(
                    status="completed",
                    progress=100.0,
                    service_results=rec["service_results"],
                    completed_at=rec["completed_at"],
                )
            )
            await session.commit()

        duration = time.time() - start
        m.scan_duration_seconds.labels(service="orchestrator").observe(duration)
        m.active_scans.labels(service="orchestrator").dec()
        logger.info(f"[{orchestration_id}] Pipeline completed in {duration:.1f}s")

    except Exception as e:
        logger.error(f"[{orchestration_id}] Pipeline failed at {rec.get('current_stage')}: {e}")
        rec["status"] = "failed"
        rec["error"] = str(e)
        rec["completed_at"] = now_ist()
        async with AsyncSessionLocal() as session:
            await session.execute(
                update(ScanJobRow)
                .where(ScanJobRow.scan_id == orchestration_id)
                .values(
                    status="failed",
                    error=str(e),
                    service_results=rec["service_results"],
                    completed_at=rec["completed_at"],
                )
            )
            await session.commit()
        m.active_scans.labels(service="orchestrator").dec()


async def _persist_progress(orchestration_id: str, rec: dict):
    """Checkpoint current progress + partial service_results to DB."""
    async with AsyncSessionLocal() as session:
        await session.execute(
            update(ScanJobRow)
            .where(ScanJobRow.scan_id == orchestration_id)
            .values(
                progress=rec["progress"],
                service_results=rec["service_results"],
            )
        )
        await session.commit()


async def _run_service(
    service_name: str,
    config: ScanConfig,
    headers: dict,
    extra_body: dict,
    on_status=None,
) -> dict:
    url = SERVICES[service_name]
    endpoint_map = {"scanner": "/scan", "validator": "/validate", "simulator": "/simulate"}
    id_key_map  = {"scanner": "scan_id", "validator": "validation_id", "simulator": "simulation_id"}

    endpoint = endpoint_map[service_name]
    id_key    = id_key_map[service_name]
    resource  = endpoint.lstrip("/")

    body = {"config": config.dict(), **extra_body}

    async with httpx.AsyncClient(headers=headers, timeout=None) as client:
        r = await client.post(f"{url}{endpoint}", json=body, timeout=30.0)
        if r.status_code != 200:
            raise RuntimeError(f"{service_name} failed to start: {r.status_code} {r.text}")

        job_id = r.json()[id_key]

        while True:
            sr = await client.get(f"{url}/{resource}/{job_id}/status", timeout=10.0)
            if sr.status_code != 200:
                raise RuntimeError(f"Status check failed for {service_name}: {sr.status_code}")

            data = sr.json()
            if on_status:
                on_status(data)
            if data["status"] in ("completed", "failed", "cancelled"):
                rr = await client.get(f"{url}/{resource}/{job_id}/results", timeout=10.0)
                return {
                    "status": data["status"],
                    "service_id": job_id,
                    "results": rr.json() if rr.status_code == 200 else {},
                }

            await asyncio.sleep(1.5)


def _extract_vulnerabilities(scanner_result: dict) -> list:
    """Pull the list of vulnerable/failed TestResult dicts from a scanner result."""
    try:
        all_results = scanner_result.get("results", {}).get("results", [])
        return [r for r in all_results if r.get("status") in ("vulnerable", "failed")]
    except Exception:
        return []


def _normalize_category(raw: str) -> str:
    """Normalize human-readable or enum TestResult category labels to snake_case keys."""
    norm = raw.strip().lower().replace("/", "_").replace("-", "_").replace(" ", "_")
    aliases = {
        "authentication_flow": "auth_flow_testing",
        "cross_site_scripting": "xss",
        "ssl_tls_security": "ssl_tls_security",
    }
    return aliases.get(norm, norm)


def _findings_to_scenarios(findings: list) -> list:
    """
    Map scanner vulnerability categories to simulator attack scenarios.
    Always include basic_attacks; add advanced/pentest based on findings.
    """
    scenarios = ["basic_attacks"]

    categories = {_normalize_category(f.get("category", "")) for f in findings}

    advanced_triggers = {
        "sql_injection", "authentication_bypass", "command_injection",
        "xxe_injection", "ssrf", "idor", "broken_access_control",
        "auth_flow_testing", "ssti", "nosql_injection", "deserialization",
    }
    pentest_triggers = {
        "file_upload_security", "cors_misconfiguration", "path_traversal",
        "api_security", "http_smuggling", "cache_poisoning",
    }

    if categories & advanced_triggers:
        scenarios.append("advanced_attacks")
    if categories & pentest_triggers:
        scenarios.append("penetration_testing")

    return scenarios


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
