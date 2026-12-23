"""Check the three tdl frontends without a login, user chats or network requests."""
import asyncio
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

import app
import tdl_web
from tga_paths import data_directory

ROOT = Path(__file__).resolve().parents[1]


def test_no_implicit_cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TG_DATA_DIR", raising=False)
    assert data_directory() == ROOT / ".local"
    monkeypatch.setenv("TG_DATA_DIR", "relative")
    with pytest.raises(ValueError):
        data_directory()


def test_session_boundaries(tmp_path, monkeypatch):
    monkeypatch.setenv("TG_DATA_DIR", str(tmp_path))
    bridge = tdl_web.create_app().state.tdl_bridge
    credentials = app.create_app().state.runtime.credentials_path
    assert credentials == tmp_path / "sessions/telethon/settings.json"
    assert bridge.executable == tmp_path / "runtime/tdl/bin/tdl.exe"
    for profile in ("browser/browser-ui", "cli/test-export", "bulk/default"):
        path = tmp_path / "sessions" / profile
        path.parent.mkdir(parents=True)
        path.write_bytes(b"test-only")
    assert bridge.as_public_state()["has_local_session"]
    asyncio.run(bridge.clear_local_session())
    assert not bridge.as_public_state()["has_local_session"]
    assert (tmp_path / "sessions/cli/test-export").exists()
    assert (tmp_path / "sessions/bulk/default").exists()


@pytest.fixture()
def fixture_tdl(tmp_path, monkeypatch):
    compiler = Path(os.getenv("WINDIR", "")) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    if not compiler.exists():
        pytest.skip("Windows .NET Framework compiler required for offline process tests")
    data = tmp_path / "data with spaces"
    exe = data / "runtime/tdl/bin/tdl.exe"
    exe.parent.mkdir(parents=True)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("TG_DATA_DIR", str(data))
    subprocess.run([compiler, "/nologo", f"/out:{exe}", ROOT / "tests/FixtureTdl.cs"], check=True)
    return data


def test_browser_process(fixture_tdl):
    async def run():
        bridge = tdl_web.create_app().state.tdl_bridge
        await bridge.restore_local_session()
        assert (await bridge.list_chats())[0].peer_id == "77"
        job = await bridge.start_export("77")
        await bridge.export_task
        assert job.status == "completed"
        assert job.exported_messages == 2
        assert job.result_path.is_relative_to(fixture_tdl)
        await bridge.shutdown()
    asyncio.run(run())


def test_powershell_process(fixture_tdl):
    subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-File",
                    ROOT / "scripts/tdl_test_export.ps1", "-Chat", "@example00",
                    "-Namespace", "browser-ui", "-SkipLogin"], timeout=30, check=True)
    file, = (fixture_tdl / "tg_chats").glob("*/tdl-export.json")
    assert json.loads(file.read_text())["id"] == 77


def test_bulk_process(fixture_tdl):
    if shutil.disk_usage(fixture_tdl).free < 5 * 1024**3:
        pytest.skip("Batch runner requires 5 GiB free")
    catalog = fixture_tdl / "research/telegram_jobs_2026-09-29"
    catalog.mkdir(parents=True)
    items = [dict(handle=f"example{i:02}", title="Example", category="it",
                  kind="channel", status="recent_visible_posts") for i in range(416)]
    (catalog / "telegram_job_channels.json").write_text(json.dumps({"records": items}))
    original = fixture_tdl / "tg_chats/Example__77/tdl-export.json"
    original.parent.mkdir(parents=True)
    original.write_text('{"id":77,"messages":[{"id":1,"text":"old"}]}')
    script = ROOT / "scripts/bulk_tg_jobs.mjs"
    folder = original.parents[1] / "_bulk_jobs_2026-09-29"
    manifest = folder / "manifest.json"
    subprocess.run(["node", script, "plan"], check=True, timeout=30)
    plan = json.loads(manifest.read_text())
    assert len(plan["items"]) == 416
    plan["items"] = plan["items"][:1]  # run just one synthetic job
    manifest.write_text(json.dumps(plan))
    subprocess.run(["node", script, "run"], check=True, timeout=30)
    job, = json.loads(manifest.read_text())["items"]
    assert job["status"] == "completed"
    assert job["new_messages"] == 1 and job["messages"] == 2
    output = Path(job["output_file"])
    assert output.is_relative_to(folder)
    assert json.loads(output.read_text())["messages"][1]["text"] == "edited"
    assert json.loads(original.read_text())["messages"][0]["text"] == "old"
