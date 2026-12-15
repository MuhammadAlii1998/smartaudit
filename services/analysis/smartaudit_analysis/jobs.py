"""Job queue with per-user quotas.

Privacy design: contract files and reports live only in process memory, and are dropped when the
client deletes the job, or after `RESULT_TTL_S`, whichever is first. SQLite holds metadata
without content (job id, a salted hash of the client id, times, status, duration), which is what
the queue and the quotas need.
"""

from __future__ import annotations

import hashlib
import os
import queue
import secrets
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field

from .config import tools_config
from .schema import Report, SourceFile, ToolResult

RESULT_TTL_S = int(os.environ.get("SMARTAUDIT_RESULT_TTL_S", "900"))
_SALT = os.environ.get("SMARTAUDIT_CLIENT_SALT") or secrets.token_hex(16)


class QuotaExceeded(Exception):
    pass


# One audit runs three tools at once, each with one CPU; Mythril and Echidna may use 2 GB each.
CPUS_PER_AUDIT = 3
GB_PER_AUDIT = 5


def _total_memory_gb() -> float | None:
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 1024**3
    except (ValueError, OSError, AttributeError):
        return None


def worker_count(setting: int | str | None = None, cpus: int | None = None, mem_gb: float | None = None) -> int:
    """How many audits run at a time: SMARTAUDIT_WORKERS, else tools.json queue.workers.

    "auto" fits as many audits as both the CPUs and the memory allow, and never fewer than one.
    """
    if setting is None:
        setting = os.environ.get("SMARTAUDIT_WORKERS") or tools_config()["queue"].get("workers", 1)
    if str(setting) != "auto":
        return max(1, int(setting))
    cpus = cpus if cpus is not None else (os.cpu_count() or 1)
    mem_gb = mem_gb if mem_gb is not None else _total_memory_gb()
    by_cpu = cpus // CPUS_PER_AUDIT
    by_mem = int(mem_gb // GB_PER_AUDIT) if mem_gb else by_cpu
    return max(1, min(by_cpu, by_mem))


def client_hash(client_id: str) -> str:
    return hashlib.sha256((_SALT + client_id).encode()).hexdigest()[:32]


@dataclass
class Job:
    id: str
    client: str
    files: list[SourceFile] | None
    tools: list[str]
    depth: str = "full"
    status: str = "queued"  # queued | running | done | error
    created: float = field(default_factory=time.time)
    finished: float | None = None
    tool_status: dict[str, ToolResult] = field(default_factory=dict)
    report: Report | None = None
    error: str | None = None
    position: int = 0


class JobStore:
    def __init__(self, db_path: str, analyse: Callable, workers: int | None = None):
        self.db_path = db_path
        self._analyse = analyse
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()
        self._q: queue.Queue[str] = queue.Queue()
        self._db = sqlite3.connect(db_path, check_same_thread=False)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, client TEXT, created REAL, "
            "finished REAL, status TEXT, tools TEXT, duration REAL)"
        )
        self._db.commit()
        self._stop = threading.Event()
        n = workers or worker_count()
        self._threads = [threading.Thread(target=self._work, daemon=True) for _ in range(n)]
        for t in self._threads:
            t.start()
        self._janitor = threading.Thread(target=self._sweep, daemon=True)
        self._janitor.start()

    # ------------------------------------------------------------------ quota

    def check_quota(self, client: str) -> None:
        """Call with self._lock held."""
        q = tools_config()["queue"]
        hour_ago = time.time() - 3600
        (recent,) = self._db.execute(
            "SELECT COUNT(*) FROM jobs WHERE client = ? AND created > ?", (client, hour_ago)
        ).fetchone()
        if recent >= q["max_jobs_per_user_per_hour"]:
            raise QuotaExceeded(f"Limit of {q['max_jobs_per_user_per_hour']} audits per hour reached. Try again later.")
        pending = sum(1 for j in self._jobs.values() if j.client == client and j.status in ("queued", "running"))
        if pending >= q["max_queued_per_user"]:
            raise QuotaExceeded(f"You already have {pending} audits waiting. Wait for one to finish.")

    # ------------------------------------------------------------------ api

    def submit(self, client_id: str, files: list[SourceFile], tools: list[str], depth: str = "full") -> Job:
        client = client_hash(client_id)
        with self._lock:
            self.check_quota(client)
            job = Job(id=uuid.uuid4().hex, client=client, files=files, tools=tools, depth=depth)
            self._jobs[job.id] = job
            self._db.execute(
                "INSERT INTO jobs (id, client, created, status, tools) VALUES (?, ?, ?, ?, ?)",
                (job.id, client, job.created, job.status, ",".join(tools)),
            )
            self._db.commit()
        self._q.put(job.id)
        return job

    def get(self, job_id: str, client_id: str) -> Job | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job or job.client != client_hash(client_id):
                return None
            if job.status == "queued":
                order = [j for j in self._jobs.values() if j.status == "queued"]
                order.sort(key=lambda j: j.created)
                job.position = next((i for i, j in enumerate(order) if j.id == job_id), 0) + 1
            return job

    def delete(self, job_id: str, client_id: str) -> bool:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job or job.client != client_hash(client_id):
                return False
            if job.status in ("queued", "running"):
                job.files = None  # the worker sees None and drops the job
            del self._jobs[job_id]
            return True

    def held_content(self) -> list[str]:
        """For tests: every piece of contract text currently held in memory."""
        with self._lock:
            return [f.content for j in self._jobs.values() for f in (j.files or [])]

    def shutdown(self) -> None:
        self._stop.set()

    # ------------------------------------------------------------------ worker

    def _work(self) -> None:
        while not self._stop.is_set():
            try:
                job_id = self._q.get(timeout=0.5)
            except queue.Empty:
                continue
            with self._lock:
                job = self._jobs.get(job_id)
                if not job or job.files is None:
                    continue
                job.status = "running"
                files = job.files
            start = time.time()

            def on_update(tool: str, r: ToolResult, job=job) -> None:
                with self._lock:
                    job.tool_status[tool] = r

            try:
                report = self._analyse(files, tools=job.tools, on_update=on_update, depth=job.depth)
                with self._lock:
                    job.report, job.status = report, "done"
            except Exception as e:  # noqa: BLE001
                with self._lock:
                    job.status, job.error = "error", f"{type(e).__name__}: {e}"
            finally:
                with self._lock:
                    job.files = None  # the contract text is no longer needed
                    job.finished = time.time()
                    self._db.execute(
                        "UPDATE jobs SET finished = ?, status = ?, duration = ? WHERE id = ?",
                        (job.finished, job.status, round(job.finished - start, 2), job.id),
                    )
                    self._db.commit()

    def _sweep(self) -> None:
        while not self._stop.wait(5):
            cutoff = time.time() - RESULT_TTL_S
            with self._lock:
                for jid in [j.id for j in self._jobs.values() if j.finished and j.finished < cutoff]:
                    del self._jobs[jid]
