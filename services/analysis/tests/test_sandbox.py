"""Sandbox isolation: the flags are checked as data, and (when Docker images exist) enforced for real."""

import os
import subprocess
from pathlib import Path

import pytest

from smartaudit_analysis.pipeline import InputError, validate
from smartaudit_analysis.sandbox import DockerSandbox, Limits, LocalSandbox, workspace
from smartaudit_analysis.schema import SourceFile


def test_docker_command_has_isolation_flags(tmp_path):
    sb = DockerSandbox({"slither": "img"})
    cmd = sb.command("slither", ["slither", "/work/a.sol"], tmp_path, Limits(memory="1g", cpus="1", pids=64), "n", {"SOLC_VERSION": "0.8.26"})
    joined = " ".join(cmd)
    assert "--network none" in joined
    assert "--read-only" in cmd
    assert "--memory 1g" in joined and "--memory-swap 1g" in joined
    assert "--cpus 1" in joined and "--pids-limit 64" in joined
    assert "--cap-drop ALL" in joined
    assert "no-new-privileges" in joined
    assert "--log-driver none" in joined  # container output never lands in Docker's logs
    assert f"{tmp_path}:/work:ro" in cmd
    assert "--user" in cmd and "65534:65534" in cmd
    assert "SOLC_VERSION=0.8.26" in cmd


def test_workspace_is_deleted_even_on_error():
    seen = {}
    with pytest.raises(RuntimeError):
        with workspace([SourceFile(path="a/B.sol", content="contract B {}")]) as ws:
            seen["ws"] = ws
            assert (ws / "a" / "B.sol").read_text() == "contract B {}"
            raise RuntimeError("tool crashed")
    assert not seen["ws"].exists()


@pytest.mark.parametrize("bad", ["../x.sol", "/etc/passwd.sol", "a/../../b.sol"])
def test_workspace_rejects_escaping_paths(bad):
    with pytest.raises(ValueError):
        with workspace([SourceFile(path=bad, content="")]):
            pass


@pytest.mark.parametrize(
    "files,msg",
    [
        ([], "at least one"),
        ([SourceFile(path="a.txt", content="")], "only .sol"),
        ([SourceFile(path="../a.sol", content="")], "invalid path"),
        ([SourceFile(path="a b.sol", content="")], "letters"),
        ([SourceFile(path="a.sol", content=""), SourceFile(path="a.sol", content="")], "duplicate"),
        ([SourceFile(path="a.sol", content="x" * 600_000)], "larger than"),
        ([SourceFile(path="__SmartAuditHarness.sol", content="")], "invalid path"),
    ],
)
def test_validate(files, msg):
    with pytest.raises(InputError, match=msg):
        validate(files)


def test_local_timeout_kills_process(tmp_path):
    sb = LocalSandbox()
    r = sb.run("sleep", ["sleep", "30"], tmp_path, Limits(timeout_s=1))
    assert r.timed_out and r.duration_s < 10


def test_local_env_is_minimal(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRET_TOKEN", "do-not-leak")
    sb = LocalSandbox()
    r = sb.run("env", ["env"], tmp_path, Limits(timeout_s=10), env={"SOLC_VERSION": "0.8.26"})
    assert "do-not-leak" not in r.stdout
    assert "SOLC_VERSION=0.8.26" in r.stdout


# ---- enforced for real, inside the tool images -----------------------------------------


def _docker(tmp_path, argv, limits=None):
    # pytest makes tmp_path 0700; the container user (65534) must be able to enter /work, as it can
    # with the real workspace(), which sets 0755. Docker Desktop on macOS hides this; Linux does not.
    os.chmod(tmp_path, 0o755)
    sb = DockerSandbox({"slither": "smartaudit/slither:0.11.4"})
    return sb.run("slither", argv, tmp_path, limits or Limits(timeout_s=60, memory="256m"))


@pytest.mark.docker
def test_container_has_no_network(tmp_path):
    r = _docker(tmp_path, ["python3", "-c",
        "import socket\ntry:\n socket.create_connection(('1.1.1.1', 53), timeout=3); print('NET-OK')\nexcept OSError as e: print('NET-BLOCKED', e)"])  # fmt: skip
    assert "NET-BLOCKED" in r.stdout, r.stdout + r.stderr


@pytest.mark.docker
def test_container_root_fs_and_mount_are_read_only(tmp_path):
    (tmp_path / "c.sol").write_text("contract C {}")
    r = _docker(tmp_path, ["sh", "-c", "touch /work/x 2>&1; touch /usr/x 2>&1; touch /tmp/ok && echo TMP-OK"])
    assert r.stdout.count("Read-only file system") == 2, r.stdout
    assert "TMP-OK" in r.stdout
    assert not (tmp_path / "x").exists()


@pytest.mark.docker
def test_container_memory_limit(tmp_path):
    r = _docker(tmp_path, ["python3", "-c", "x = bytearray(600 * 1024 * 1024); print('ALLOCATED')"], Limits(timeout_s=60, memory="256m"))
    assert "ALLOCATED" not in r.stdout
    assert r.exit_code != 0


@pytest.mark.docker
def test_container_timeout_is_enforced(tmp_path):
    r = _docker(tmp_path, ["sleep", "60"], Limits(timeout_s=3))
    assert r.timed_out and r.duration_s < 30
    names = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True).stdout
    assert "sa-slither-" not in names


@pytest.mark.docker
def test_container_runs_unprivileged(tmp_path):
    r = _docker(tmp_path, ["id", "-u"])
    assert r.stdout.strip() == "65534"


def test_find_docker_looks_beyond_a_minimal_path(tmp_path, monkeypatch):
    # macOS gives apps opened from Finder PATH=/usr/bin:/bin:/usr/sbin:/sbin, without /usr/local/bin.
    from smartaudit_analysis.sandbox import find_docker

    fake = tmp_path / "docker"
    fake.write_text("#!/bin/sh\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", "/nonexistent")
    assert find_docker(extra_dirs=[str(tmp_path)]) == str(fake)
    assert find_docker(extra_dirs=[]) == "docker"
