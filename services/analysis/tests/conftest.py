import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

REPO = Path(__file__).resolve().parents[3]
BENCH = REPO / "benchmarks" / "contracts"
FIXTURES = Path(__file__).parent / "fixtures"

# Local tools (solc-select / slither) may live in the user's Python bin directory.
_extra = os.environ.get("SMARTAUDIT_TOOL_PATH", "")
_user_bin = Path.home() / "Library" / "Python" / "3.9" / "bin"
if _user_bin.exists() and str(_user_bin) not in _extra:
    os.environ["SMARTAUDIT_TOOL_PATH"] = os.pathsep.join(filter(None, [_extra, str(_user_bin)]))


def _which(name: str) -> bool:
    path = os.pathsep.join([os.environ.get("SMARTAUDIT_TOOL_PATH", ""), os.environ.get("PATH", "")])
    return shutil.which(name, path=path) is not None


def _docker_images_ready() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        r = subprocess.run(["docker", "image", "inspect", "smartaudit/slither:0.11.4"], capture_output=True, timeout=20)
    except Exception:
        return False
    return r.returncode == 0


HAVE_LOCAL = _which("solc") and _which("slither")
HAVE_DOCKER = _docker_images_ready()


def pytest_collection_modifyitems(config, items):
    for item in items:
        if "localtools" in item.keywords and not HAVE_LOCAL:
            item.add_marker(pytest.mark.skip(reason="solc and slither not on PATH"))
        if "docker" in item.keywords and not HAVE_DOCKER:
            item.add_marker(pytest.mark.skip(reason="tool images not built (tools/build.sh)"))
        if "slow" in item.keywords and not os.environ.get("SMARTAUDIT_SLOW"):
            item.add_marker(pytest.mark.skip(reason="set SMARTAUDIT_SLOW=1 to run Mythril/Echidna tests"))


@pytest.fixture
def bench():
    return BENCH
