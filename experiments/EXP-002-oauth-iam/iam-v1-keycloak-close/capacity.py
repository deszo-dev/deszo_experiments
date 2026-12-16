"""Capacity accounting for the two new no-build, cached, disposable D0 profiles."""

import json
import os
from pathlib import Path
import shutil
import subprocess
from provider_v1 import lab
from qualify import Log

DISK = Path(os.environ["LOCALAPPDATA"]) / "Docker/wsl/disk/docker_data.vhdx"
GIB = 1024**3
MINIMUM = 16
RESERVE = 12
MAX_GROWTH = 2


def free():
    return shutil.disk_usage(DISK.parent).free


def inventory():
    # Preserve the historical 24 GiB check for K1. K2–K5 have no build or pull
    # and add ongoing checks. Verify local Desktop and every required platform image.
    context = json.loads(
        subprocess.check_output(["docker", "context", "inspect", "desktop-linux"])
    )
    if (
        context[0]["Endpoints"]["docker"]["Host"]
        != "npipe:////./pipe/dockerDesktopLinuxEngine"
    ):
        raise RuntimeError("expected_local_desktop_linux")
    info = lab.docker(
        "info",
        "--format",
        "{{.ID}} {{.ServerVersion}} {{.OSType}} {{.Architecture}} {{.NCPU}} {{.MemTotal}}",
    ).split()
    available = free()
    if (
        info[2:4] != ["linux", "x86_64"]
        or int(info[4]) < 4
        or int(info[5]) < 6 * GIB
        or available < MINIMUM * GIB
    ):
        raise RuntimeError("supplemental_capacity")
    lock = json.loads(
        (
            Path(__file__).resolve().parents[1] / "iam-v1-qualification-r/images.json"
        ).read_bytes()
    )["images"]
    for name in ("A1", "db", "proxy"):
        spec = lock[name]
        if (
            lab.docker("image", "inspect", "--format", "{{.Id}}", spec["image"])
            != spec["platform_digest"]
        ):
            raise RuntimeError("cached_images_required")
    return dict(
        context="desktop-linux",
        engine=info[1],
        platform="linux/amd64",
        cpu=int(info[4]),
        ram=int(info[5]),
        host="Windows Docker Desktop WSL2",
        host_free=available,
        vhdx_length=DISK.stat().st_size,
        compose=lab.docker("compose", "version", "--short"),
        cached_images_verified=True,
    )


class Measured(Log):
    def __init__(self, directory):
        super().__init__(directory)
        self.baseline = DISK.stat().st_size

    def event(self, phase, **entry):
        avail = free()
        growth = DISK.stat().st_size - self.baseline
        event = super().event(
            phase, host_free_bytes=avail, vhdx_delta_bytes=growth, **entry
        )
        if growth > MAX_GROWTH * GIB:
            raise RuntimeError("vhdx_growth")
        if avail < RESERVE * GIB:
            raise RuntimeError("disk_reserve")
        return event
