"""Run one tool in an isolated sandbox.

Two backends share one interface:

* DockerSandbox (web server, and desktop when Docker is present): one container per tool run,
  `--network none`, read-only root filesystem, the contract mounted read-only, a small tmpfs for
  scratch, CPU / memory / process limits, all capabilities dropped, and a wall-clock timeout
  enforced from outside with `docker kill`.
* LocalSandbox (desktop without Docker, and development): a subprocess with a timeout in a
  private temporary directory. It has no network isolation; on the desktop the contract never
  leaves the computer anyway, and the tools make no network calls once solc is installed.

Each run gets a fresh workspace that is deleted when the run ends, whatever the outcome.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from .schema import SourceFile


@dataclass
class Limits:
    timeout_s: int = 120
    memory: str = "1g"
    cpus: str = "1"
    pids: int = 256
    tmpfs_size: str = "256m"


@dataclass
class ExecResult:
    exit_code: int | None
    stdout: str
    stderr: str
    duration_s: float
    timed_out: bool = False
    oom_killed: bool = False
    command: list[str] = field(default_factory=list)


class SandboxUnavailable(RuntimeError):
    pass


def _safe_relpath(path: str) -> Path:
    p = Path(path)
    if p.is_absolute() or ".." in p.parts or not p.parts:
        raise ValueError(f"unsafe file path: {path!r}")
    return p


@contextmanager
def workspace(files: list[SourceFile], extra: dict[str, str] | None = None) -> Iterator[Path]:
    """A private temp dir holding the submitted files. Always deleted on exit."""
    root = Path(tempfile.mkdtemp(prefix="sa-run-"))
    try:
        os.chmod(root, 0o755)
        for f in files:
            target = root / _safe_relpath(f.path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(f.content)
        for rel, text in (extra or {}).items():
            target = root / _safe_relpath(rel)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
        for p in root.rglob("*"):
            os.chmod(p, 0o755 if p.is_dir() else 0o644)
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


class Sandbox:
    """Interface. `mount` is where the workspace appears to the tool."""

    name = "base"
    mount = "/work"

    def available(self, tool: str) -> bool:  # pragma: no cover - interface
        raise NotImplementedError

    def run(
        self, tool: str, argv: list[str], ws: Path, limits: Limits, env: dict[str, str] | None = None
    ) -> ExecResult:  # pragma: no cover
        raise NotImplementedError

    def solc_versions(self) -> list[str]:
        """solc versions this sandbox can run. Docker images are built with the configured list."""
        from .config import tools_config

        return list(tools_config()["solc_versions"])

    def path(self, rel: str) -> str:
        """Where a workspace-relative file appears to the tool."""
        return f"{self.mount}/{rel}"


DOCKER_DIRS = [
    # A desktop app started from Finder gets PATH=/usr/bin:/bin:/usr/sbin:/sbin, without these.
    "/usr/local/bin",
    "/opt/homebrew/bin",
    "/Applications/Docker.app/Contents/Resources/bin",
    os.path.expanduser("~/.docker/bin"),
    "/usr/bin",
    r"C:\Program Files\Docker\Docker\resources\bin",
]


def find_docker(name: str = "docker", extra_dirs: list[str] | None = None) -> str:
    """Absolute path of the docker CLI from PATH or the usual install folders; `name` if none."""
    dirs = extra_dirs if extra_dirs is not None else DOCKER_DIRS
    return shutil.which(name, path=os.pathsep.join([os.environ.get("PATH", ""), *dirs])) or name


class DockerSandbox(Sandbox):
    name = "docker"
    mount = "/work"

    def __init__(self, images: dict[str, str], docker_bin: str = "docker"):
        self.images = images
        self.docker = find_docker(docker_bin) if docker_bin == "docker" else docker_bin
        self._versions: list[str] | None = None

    def solc_versions(self) -> list[str]:
        """Ask the solc image which compilers it holds (written at build time by fetch_solc.py)."""
        if self._versions is None:
            r = subprocess.run(
                [self.docker, "run", "--rm", "--network", "none", self.images["solc"], "cat", "/opt/solc/VERSIONS"],
                capture_output=True, text=True, timeout=60,
            )  # fmt: skip
            found = [v.strip() for v in r.stdout.split() if v.strip()[:1].isdigit()]
            self._versions = found or super().solc_versions()
        return self._versions

    def available(self, tool: str) -> bool:
        image = self.images.get(tool)
        if not image or not shutil.which(self.docker):
            return False
        r = subprocess.run(
            [self.docker, "image", "inspect", image], capture_output=True, text=True, timeout=30
        )
        return r.returncode == 0

    def command(
        self, tool: str, argv: list[str], ws: Path, limits: Limits, name: str,
        env: dict[str, str] | None = None,
    ) -> list[str]:  # fmt: skip
        env_flags = [x for k, v in (env or {}).items() for x in ("--env", f"{k}={v}")]
        return [
            self.docker, "run", "--rm",
            "--name", name,
            "--network", "none",
            "--read-only",
            "--tmpfs", f"/tmp:rw,exec,nosuid,size={limits.tmpfs_size}",
            "--memory", limits.memory,
            "--memory-swap", limits.memory,
            "--cpus", limits.cpus,
            "--pids-limit", str(limits.pids),
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--user", "65534:65534",
            "--env", "HOME=/tmp",
            *env_flags,
            "--log-driver", "none",
            "-v", f"{ws}:{self.mount}:ro",
            "-w", "/tmp",
            self.images[tool],
            *argv,
        ]  # fmt: skip

    def run(
        self, tool: str, argv: list[str], ws: Path, limits: Limits, env: dict[str, str] | None = None
    ) -> ExecResult:
        name = f"sa-{tool}-{uuid.uuid4().hex[:12]}"
        cmd = self.command(tool, argv, ws, limits, name, env)
        start = time.monotonic()
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            out, err = proc.communicate(timeout=limits.timeout_s)
            timed_out = False
        except subprocess.TimeoutExpired:
            subprocess.run([self.docker, "kill", name], capture_output=True, timeout=30)
            out, err = proc.communicate()
            timed_out = True
        # 137 = SIGKILL: the memory limit (or our own kill on timeout).
        oom = proc.returncode == 137 and not timed_out
        return ExecResult(
            exit_code=proc.returncode,
            stdout=out,
            stderr=err,
            duration_s=round(time.monotonic() - start, 2),
            timed_out=timed_out,
            oom_killed=oom,
            command=[*argv],
        )


class LocalSandbox(Sandbox):
    name = "local"

    def __init__(self, binaries: dict[str, str] | None = None, extra_path: list[str] | None = None):
        self.binaries = binaries or {}
        self.extra_path = extra_path or []
        self.mount = "{WS}"  # replaced per run with the real workspace path

    def _env(self, scratch: Path, extra: dict[str, str] | None) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "VIRTUAL_ENV")}
        env.update(extra or {})
        env["PATH"] = os.pathsep.join([*self.extra_path, env.get("PATH", "")])
        env["HOME"] = os.environ.get("HOME", str(scratch))  # solc-select keeps its compilers in $HOME
        env["TMPDIR"] = str(scratch)
        env["PYTHONWARNINGS"] = "ignore"
        return env

    def solc_versions(self) -> list[str]:
        env = os.environ.get("SMARTAUDIT_SOLC_VERSIONS")
        if env:
            return [v.strip() for v in env.split(",") if v.strip()]
        path = os.pathsep.join([*self.extra_path, os.environ.get("PATH", "")])
        exe = shutil.which("solc-select", path=path)
        if exe:
            r = subprocess.run([exe, "versions"], capture_output=True, text=True, timeout=30)
            found = [line.split()[0] for line in r.stdout.splitlines() if line[:1].isdigit()]
            if found:
                return found
        return super().solc_versions()

    def available(self, tool: str) -> bool:
        exe = self.binaries.get(tool, tool)
        return shutil.which(exe, path=os.pathsep.join([*self.extra_path, os.environ.get("PATH", "")])) is not None

    def run(
        self, tool: str, argv: list[str], ws: Path, limits: Limits, env: dict[str, str] | None = None
    ) -> ExecResult:
        scratch = Path(tempfile.mkdtemp(prefix="sa-scratch-"))
        argv = [str(a).replace("{WS}", str(ws)) for a in argv]
        if argv and argv[0] in self.binaries:
            argv[0] = self.binaries[argv[0]]
        start = time.monotonic()
        try:
            proc = subprocess.Popen(
                argv, cwd=scratch, env=self._env(scratch, env),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                start_new_session=True,
            )  # fmt: skip
            try:
                out, err = proc.communicate(timeout=limits.timeout_s)
                timed_out = False
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, 9)
                out, err = proc.communicate()
                timed_out = True
            return ExecResult(
                exit_code=proc.returncode,
                stdout=out,
                stderr=err,
                duration_s=round(time.monotonic() - start, 2),
                timed_out=timed_out,
                command=argv,
            )
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
