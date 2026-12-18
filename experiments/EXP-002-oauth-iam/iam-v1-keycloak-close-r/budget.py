"""Windows resource envelope for the isolated runner and its host-side descendants."""

import ctypes as ct
import os
import secrets

import win32api
import win32job as w

MIB = 1024**2
HOST = 1664
CAPS = {"app": [1.2, 1088], "up": [1.05, 960], "db": [0.5, 288], "gateway": [0.25, 96]}


class Budget:
    def __init__(self):
        assert (
            sum(a[0] for a in CAPS.values()) <= 3
            and sum(a[1] for a in CAPS.values()) + HOST <= 4096
        )
        self.job = w.CreateJobObject(None, "iam-d0-" + secrets.token_hex(12))
        data = w.QueryInformationJobObject(self.job, 9)
        data["BasicLimitInformation"]["LimitFlags"] = w.JOB_OBJECT_LIMIT_JOB_MEMORY
        data["JobMemoryLimit"] = HOST * MIB
        w.SetInformationJobObject(self.job, 9, data)
        dll = ct.WinDLL("kernel32", use_last_error=True)
        self.cores = dll.GetActiveProcessorCount(0xFFFF)
        assert self.cores == os.cpu_count() and self.cores >= 4
        # JobObjectCpuRateControlInformation, ENABLE | HARD_CAP, hundredths of one percent.
        self.rate = 10000 // self.cores
        rate = (ct.c_uint32 * 2)(5, self.rate)
        j = ct.c_void_p(int(self.job))
        if not dll.SetInformationJobObject(j, 15, ct.byref(rate), ct.sizeof(rate)):
            raise ct.WinError(ct.get_last_error())
        v = (ct.c_uint32 * 2)()
        if not dll.QueryInformationJobObject(j, 15, ct.byref(v), ct.sizeof(v), None):
            raise ct.WinError(ct.get_last_error())
        assert list(v) == list(rate)
        w.AssignProcessToJobObject(self.job, win32api.GetCurrentProcess())
        assert w.IsProcessInJob(win32api.GetCurrentProcess(), self.job)
        assert w.QueryInformationJobObject(self.job, 9)["JobMemoryLimit"] == HOST * MIB

    def sample(self):
        info = w.QueryInformationJobObject(self.job, 1)
        peak = w.QueryInformationJobObject(self.job, 9)["PeakJobMemoryUsed"]
        return {
            "logical_processors": self.cores,
            "cpu_rate_1e4": self.rate,
            "cpu_cap": self.rate * self.cores / 10000,
            "memory_limit_mib": HOST,
            "peak_commit_bytes": peak,
            "processes": info["TotalProcesses"],
            "active": info["ActiveProcesses"],
            "cpu_seconds": round(
                (info["TotalUserTime"] + info["TotalKernelTime"]) / 1e7, 3
            ),
        }
