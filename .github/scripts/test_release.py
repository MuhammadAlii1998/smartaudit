import importlib.util
import pathlib
from datetime import datetime, timezone

import pytest

spec = importlib.util.spec_from_file_location("release", pathlib.Path(__file__).with_name("release.py"))
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

# What tauri-action uploads for 0.1.0 across the four build jobs.
ASSETS = [
    "SmartAudit_0.1.0_aarch64.dmg", "SmartAudit_aarch64.app.tar.gz", "SmartAudit_aarch64.app.tar.gz.sig",
    "SmartAudit_0.1.0_x64.dmg", "SmartAudit_x64.app.tar.gz", "SmartAudit_x64.app.tar.gz.sig",
    "SmartAudit_0.1.0_x64-setup.exe", "SmartAudit_0.1.0_x64-setup.exe.sig",
    "SmartAudit_0.1.0_x64_en-US.msi", "SmartAudit_0.1.0_x64_en-US.msi.sig",
    "SmartAudit_0.1.0_amd64.AppImage", "SmartAudit_0.1.0_amd64.AppImage.sig",
    "SmartAudit_0.1.0_amd64.deb", "SmartAudit_0.1.0_amd64.deb.sig",
    "SmartAudit-0.1.0-1.x86_64.rpm", "SmartAudit-0.1.0-1.x86_64.rpm.sig",
    "latest.json",
]


def test_version_of():
    assert release.version_of("v0.1.0") == "0.1.0"
    assert release.version_of("v1.2.3-rc.1") == "1.2.3-rc.1"
    with pytest.raises(SystemExit):
        release.version_of("0.1.0")
    with pytest.raises(SystemExit):
        release.version_of("v0.1")


def test_repository_versions_agree_with_each_other():
    assert len(set(release.declared_versions().values())) == 1


def test_changelog_section():
    text = "# Changelog\n\n## 0.1.0 (14 Dec 2026)\n\n- First\n\n## 0.1.0-wip.3 (12 Dec)\n\n- Old\n"
    assert release.changelog_section(text, "0.1.0") == "- First"
    with pytest.raises(SystemExit):
        release.changelog_section(text, "0.2.0")
    # A pre-release heading must not count as the final release's notes.
    with pytest.raises(SystemExit):
        release.changelog_section("## 0.1.0-wip.3 (12 Dec)\n\n- Old\n", "0.1.0")


def test_stable_plan_maps_each_installer_once():
    plan = release.stable_plan(ASSETS)
    assert plan == {
        "SmartAudit-macOS-AppleSilicon.dmg": "SmartAudit_0.1.0_aarch64.dmg",
        "SmartAudit-macOS-Intel.dmg": "SmartAudit_0.1.0_x64.dmg",
        "SmartAudit-Windows-x64-setup.exe": "SmartAudit_0.1.0_x64-setup.exe",
        "SmartAudit-Windows-x64.msi": "SmartAudit_0.1.0_x64_en-US.msi",
        "SmartAudit-Linux-x86_64.AppImage": "SmartAudit_0.1.0_amd64.AppImage",
        "SmartAudit-Linux-amd64.deb": "SmartAudit_0.1.0_amd64.deb",
        "SmartAudit-Linux-x86_64.rpm": "SmartAudit-0.1.0-1.x86_64.rpm",
    }


def test_stable_plan_fails_when_a_platform_build_is_missing():
    with pytest.raises(SystemExit, match="Intel"):
        release.stable_plan([a for a in ASSETS if "_x64.dmg" not in a])


def test_updater_manifest_covers_all_platforms():
    m = release.updater_manifest(
        "0.1.0", "- First", "https://github.com/o/r/releases/download/v0.1.0", ASSETS,
        lambda sig: f"SIG:{sig}\n", now=datetime(2026, 12, 14, tzinfo=timezone.utc),
    )
    p = m["platforms"]
    assert m["version"] == "0.1.0" and m["pub_date"] == "2026-12-14T00:00:00Z"
    assert p["darwin-aarch64"]["url"].endswith("/SmartAudit_aarch64.app.tar.gz")
    assert p["darwin-x86_64"]["url"].endswith("/SmartAudit_x64.app.tar.gz")
    assert p["windows-x86_64"]["url"].endswith("/SmartAudit_0.1.0_x64-setup.exe")
    assert p["linux-x86_64"]["url"].endswith("/SmartAudit_0.1.0_amd64.AppImage")
    assert p["windows-x86_64"]["signature"] == "SIG:SmartAudit_0.1.0_x64-setup.exe.sig"
    assert p["windows-x86_64-msi"]["url"].endswith(".msi")


def test_updater_manifest_refuses_unsigned_builds():
    unsigned = [a for a in ASSETS if not a.endswith(".sig")]
    with pytest.raises(SystemExit, match="TAURI_SIGNING_PRIVATE_KEY"):
        release.updater_manifest("0.1.0", "", "u", unsigned, lambda s: "")


def test_release_notes_link_every_fixed_name():
    notes = release.release_notes("0.1.0", "v0.1.0", "o/r", "## 0.1.0\n\n- First\n")
    for name in release.STABLE:
        assert f"https://github.com/o/r/releases/download/v0.1.0/{name}" in notes
    assert "SHA256SUMS.txt" in notes and "- First" in notes
