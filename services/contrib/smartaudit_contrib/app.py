"""Consent log and contribution queue.

Stores only scanned knowledge packages (allow-listed, enumerated fields), a pseudonymous
contributor id (a hash the client derives from a random per-install secret, used only to count
independent contributors), a hash of the withdrawal token, and the consent log. No IP address,
user agent or account is stored. Rate limiting uses an in-memory counter keyed by a salted hash
of the IP that is never written anywhere.

Lifecycle: pending -> in_run (claimed by a training snapshot; withdrawal no longer possible).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import uuid
from collections import defaultdict, deque

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy import Column, DateTime, Integer, String, Text, create_engine, func, select
from sqlalchemy.orm import Session, declarative_base, sessionmaker

from .scanner import scan

Base = declarative_base()
CONSENT_VERSIONS = {"1"}


class Contribution(Base):
    __tablename__ = "contributions"
    package_id = Column(String(36), primary_key=True)
    contributor = Column(String(64), nullable=False, index=True)
    received_week = Column(String(8), nullable=False)
    status = Column(String(16), nullable=False, default="pending", index=True)
    run_id = Column(String(36), nullable=True, index=True)
    token_hash = Column(String(64), nullable=False)
    consent_version = Column(String(8), nullable=False)
    payload = Column(Text, nullable=False)


class ConsentEvent(Base):
    __tablename__ = "consent_log"
    id = Column(Integer, primary_key=True, autoincrement=True)
    package_id = Column(String(36), nullable=False, index=True)
    action = Column(String(16), nullable=False)  # granted | withdrawn
    consent_version = Column(String(8), nullable=False)
    day = Column(String(10), nullable=False)


class Run(Base):
    __tablename__ = "runs"
    run_id = Column(String(36), primary_key=True)
    created = Column(DateTime, nullable=False, server_default=func.now())
    packages = Column(Integer, nullable=False)


class Submit(BaseModel):
    package: dict
    contributor: str = Field(pattern=r"^[0-9a-f]{64}$")
    consent_version: str


def _week(d: dt.date | None = None) -> str:
    y, w, _ = (d or dt.date.today()).isocalendar()
    return f"{y}-W{w:02d}"


class RateLimiter:
    def __init__(self, per_hour: int):
        self.per_hour = per_hour
        self.salt = secrets.token_bytes(16)
        self.hits: dict[str, deque] = defaultdict(deque)
        self.lock = threading.Lock()

    def check(self, ip: str) -> None:
        key = hashlib.sha256(self.salt + ip.encode()).hexdigest()
        now = time.time()
        with self.lock:
            q = self.hits[key]
            while q and q[0] < now - 3600:
                q.popleft()
            if len(q) >= self.per_hour:
                raise HTTPException(429, "Too many contributions from this network; try later.")
            q.append(now)


def create_app(database_url: str | None = None) -> FastAPI:
    url = database_url or os.environ.get("DATABASE_URL", "sqlite:///./contrib.sqlite3")
    if url.startswith("postgres://"):
        url = "postgresql+psycopg://" + url[len("postgres://"):]
    engine = create_engine(url, pool_pre_ping=True)
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)
    admin_token = os.environ.get("CONTRIB_ADMIN_TOKEN", "")
    limiter = RateLimiter(int(os.environ.get("CONTRIB_PER_HOUR", "20")))

    app = FastAPI(title="SmartAudit contributions", version="0.1.0", docs_url=None, redoc_url=None)
    origins = [o for o in os.environ.get("CONTRIB_ALLOWED_ORIGINS", "http://localhost:5173").split(",") if o]
    app.add_middleware(
        CORSMiddleware, allow_origins=origins, allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["content-type", "x-withdraw-token"],
    )  # fmt: skip
    app.state.engine = engine

    def require_admin(token: str | None) -> None:
        if not admin_token or not token or not hmac.compare_digest(token, admin_token):
            raise HTTPException(401, "Admin token required.")

    @app.get("/v1/health")
    def health():
        return {"ok": True}

    @app.post("/v1/contributions", status_code=201)
    def submit(body: Submit, request: Request):
        limiter.check(request.client.host if request.client else "unknown")
        if body.consent_version not in CONSENT_VERSIONS:
            raise HTTPException(422, "Unknown consent version.")
        problems = scan(body.package)
        if problems:
            raise HTTPException(422, {"rejected": True, "problems": problems})
        token = secrets.token_urlsafe(32)
        pkg_id = body.package["package_id"]
        with Session(engine) as s, s.begin():
            if s.get(Contribution, pkg_id):
                raise HTTPException(409, "This package was already sent.")
            s.add(Contribution(
                package_id=pkg_id, contributor=body.contributor, received_week=_week(), status="pending",
                token_hash=hashlib.sha256(token.encode()).hexdigest(), consent_version=body.consent_version,
                payload=json.dumps(body.package, sort_keys=True),
            ))  # fmt: skip
            s.add(ConsentEvent(package_id=pkg_id, action="granted", consent_version=body.consent_version, day=dt.date.today().isoformat()))
        return {"package_id": pkg_id, "withdraw_token": token, "status": "pending"}

    def _owned(s: Session, pkg_id: str, token: str | None) -> Contribution:
        c = s.get(Contribution, pkg_id)
        if not c or not token or not hmac.compare_digest(c.token_hash, hashlib.sha256(token.encode()).hexdigest()):
            raise HTTPException(404, "No such contribution.")
        return c

    @app.get("/v1/contributions/{pkg_id}")
    def status(pkg_id: str, x_withdraw_token: str | None = Header(default=None)):
        with Session(engine) as s:
            c = _owned(s, pkg_id, x_withdraw_token)
            return {"package_id": pkg_id, "status": c.status}

    @app.delete("/v1/contributions/{pkg_id}", status_code=204)
    def withdraw(pkg_id: str, x_withdraw_token: str | None = Header(default=None)):
        with Session(engine) as s, s.begin():
            c = _owned(s, pkg_id, x_withdraw_token)
            if c.status != "pending":
                raise HTTPException(409, "This contribution is already part of a training run and is aggregated; it can no longer be traced to you or removed.")
            s.delete(c)
            s.add(ConsentEvent(package_id=pkg_id, action="withdrawn", consent_version=c.consent_version, day=dt.date.today().isoformat()))

    # ------------------------------------------------------------------ training pipeline only

    @app.post("/v1/admin/runs")
    def snapshot(x_admin_token: str | None = Header(default=None)):
        """Claim every pending package for a new training run. After this, withdrawal is impossible."""
        require_admin(x_admin_token)
        run_id = str(uuid.uuid4())
        with Session(engine) as s, s.begin():
            rows = s.scalars(select(Contribution).where(Contribution.status == "pending").with_for_update()).all()
            for c in rows:
                c.status, c.run_id = "in_run", run_id
            s.add(Run(run_id=run_id, packages=len(rows)))
        return {"run_id": run_id, "packages": len(rows)}

    @app.get("/v1/admin/runs/{run_id}")
    def export(run_id: str, x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        with Session(engine) as s:
            rows = s.scalars(select(Contribution).where(Contribution.run_id == run_id)).all()
            return {
                "run_id": run_id,
                "packages": [{"contributor": c.contributor, "package": json.loads(c.payload)} for c in rows],
            }

    return app


def main() -> None:
    import uvicorn

    # Behind the reverse proxy, take the client address from X-Forwarded-For (rate limiting only;
    # the address is hashed with a per-process salt and never stored).
    uvicorn.run(
        create_app(), host=os.environ.get("CONTRIB_HOST", "0.0.0.0"), port=int(os.environ.get("CONTRIB_PORT", "8788")),
        access_log=False, proxy_headers=True, forwarded_allow_ips=os.environ.get("FORWARDED_ALLOW_IPS", "127.0.0.1"),
    )  # fmt: skip


if __name__ == "__main__":
    main()
