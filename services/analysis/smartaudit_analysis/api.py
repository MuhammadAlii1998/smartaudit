"""HTTP API of the analysis service.

Web mode (default): runs on the project's server behind the static web app; Docker sandboxes,
quotas, optional Cloudflare Turnstile check, results kept in memory only.
Desktop mode (SMARTAUDIT_MODE=desktop): bound to 127.0.0.1 by the desktop shell; no quotas.

Logging rule: no request or response body, file name or finding text is ever logged. The access
log records method, route template, status and duration only.
"""

from __future__ import annotations

import logging
import os
import time
from typing import Annotated, Literal

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from . import pipeline
from .config import tools_config
from .jobs import JobStore, QuotaExceeded
from .pipeline import ALL_TOOLS, InputError
from .merge import merge_findings
from .schema import CompileResult, MergedFinding, Report, SourceFile, ToolResult

MODE = os.environ.get("SMARTAUDIT_MODE", "web")
log = logging.getLogger("smartaudit.access")

PRIVACY_NOTICE = (
    "Your contract is sent to the SmartAudit server only to run Slither, Mythril and Echidna. "
    "Each tool runs in a separate container with no network access. The files are deleted when "
    "the run ends, the report is kept in memory until you close it (at most 15 minutes), no "
    "contract text is written to logs, and no copy is kept. The chat runs in your browser. "
    "For audits that never leave your computer, use the desktop app."
)


class AuditRequest(BaseModel):
    files: list[SourceFile] = Field(min_length=1)
    tools: list[str] = Field(default_factory=lambda: list(ALL_TOOLS))
    depth: Literal["quick", "full"] = "full"
    turnstile_token: str | None = None


class AuditState(BaseModel):
    id: str
    status: str
    position: int = 0
    tools: dict[str, ToolResult] = Field(default_factory=dict)
    # While tools are still running: the merged ranking of the tools that have finished so far.
    merged: list[MergedFinding] = Field(default_factory=list)
    report: Report | None = None
    error: str | None = None


class CompileRequest(BaseModel):
    files: list[SourceFile] = Field(min_length=1)


def create_app(store: JobStore | None = None, analyse=None) -> FastAPI:
    app = FastAPI(title="SmartAudit analysis", version="0.1.0", docs_url=None, redoc_url=None)
    origins = [o for o in os.environ.get("SMARTAUDIT_ALLOWED_ORIGINS", "http://localhost:5173").split(",") if o]
    app.add_middleware(
        CORSMiddleware, allow_origins=origins, allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["content-type", "x-client-id"],
    )  # fmt: skip
    if store is None:
        db = os.environ.get("SMARTAUDIT_DB", ":memory:" if MODE == "desktop" else "/var/lib/smartaudit/jobs.sqlite3")
        if db != ":memory:":
            os.makedirs(os.path.dirname(db), exist_ok=True)
        store = JobStore(db, analyse or pipeline.analyse)
    app.state.store = store

    @app.middleware("http")
    async def access_log(request: Request, call_next):
        start = time.monotonic()
        response = await call_next(request)
        route = request.scope.get("route")
        path = getattr(route, "path", "unmatched")
        log.info("%s %s %s %.0fms", request.method, path, response.status_code, (time.monotonic() - start) * 1000)
        return response

    def client_id(x_client_id: Annotated[str | None, Header()] = None) -> str:
        if not x_client_id or not (8 <= len(x_client_id) <= 128):
            raise HTTPException(400, "Missing or invalid X-Client-Id header.")
        return x_client_id

    async def verify_turnstile(token: str | None, request: Request) -> None:
        secret = os.environ.get("TURNSTILE_SECRET")
        if not secret or MODE == "desktop":
            return
        if not token:
            raise HTTPException(403, "Bot check missing.")
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.post(
                "https://challenges.cloudflare.com/turnstile/v0/siteverify",
                data={"secret": secret, "response": token, "remoteip": request.client.host if request.client else ""},
            )
        if not r.json().get("success"):
            raise HTTPException(403, "Bot check failed.")

    if MODE == "desktop":
        from .desktop_api import from_env

        router = from_env()
        if router is not None:
            app.include_router(router)

    @app.get("/api/health")
    def health():
        return {"ok": True, "mode": MODE}

    @app.get("/api/info")
    def info():
        cfg = tools_config()
        return {
            "mode": MODE,
            "privacy_notice": PRIVACY_NOTICE,
            "tools": {k: v["image"] for k, v in cfg["tools"].items()},
            "solc_versions": cfg["solc_versions"],
            "limits": cfg["queue"],
        }

    @app.post("/api/audits", response_model=AuditState, status_code=202)
    async def submit(body: AuditRequest, request: Request, cid: str = Depends(client_id)):
        await verify_turnstile(body.turnstile_token, request)
        tools = [t for t in body.tools if t in ALL_TOOLS]
        if not tools:
            raise HTTPException(422, "Choose at least one of slither, mythril, echidna.")
        try:
            pipeline.validate(body.files)
            job = app.state.store.submit(cid, body.files, tools, body.depth)
        except InputError as e:
            raise HTTPException(422, str(e)) from None
        except QuotaExceeded as e:
            raise HTTPException(429, str(e)) from None
        return AuditState(id=job.id, status=job.status)

    @app.get("/api/audits/{job_id}", response_model=AuditState)
    def state(job_id: str, cid: str = Depends(client_id)):
        job = app.state.store.get(job_id, cid)
        if not job:
            raise HTTPException(404, "No such audit (it may have expired).")
        tools = dict(job.tool_status)
        partial = [] if job.report is not None else merge_findings([f for r in tools.values() if r.status == "ok" for f in r.findings])
        return AuditState(
            id=job.id, status=job.status, position=job.position,
            tools=tools, merged=partial, report=job.report, error=job.error,
        )  # fmt: skip

    @app.delete("/api/audits/{job_id}", status_code=204)
    def delete(job_id: str, cid: str = Depends(client_id)):
        app.state.store.delete(job_id, cid)

    @app.post("/api/compile", response_model=CompileResult)
    def compile_(body: CompileRequest, cid: str = Depends(client_id)):
        try:
            return pipeline.compile_only(body.files)
        except InputError as e:
            raise HTTPException(422, str(e)) from None

    return app


def main() -> None:
    import uvicorn

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    host = "127.0.0.1" if MODE == "desktop" else os.environ.get("SMARTAUDIT_HOST", "0.0.0.0")
    port = int(os.environ.get("SMARTAUDIT_PORT", "8787"))
    # uvicorn's own access log prints full paths and query strings; ours prints route templates only.
    uvicorn.run(create_app(), host=host, port=port, access_log=False, log_level="warning")


if __name__ == "__main__":
    main()
