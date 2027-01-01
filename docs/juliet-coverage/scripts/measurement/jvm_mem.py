#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Peak / current working set of a Windows process, without psutil.

`PeakWorkingSetSize` is maintained by the OS, so one read shortly before the
process exits already holds the peak -- no sampling interval can miss it.
`WorkingSetSize` is the current value and is what the concurrency monitor sums.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010


class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_psapi = ctypes.WinDLL("psapi", use_last_error=True)

_kernel32.OpenProcess.restype = wintypes.HANDLE
_kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_psapi.GetProcessMemoryInfo.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS), wintypes.DWORD
]
_psapi.GetProcessMemoryInfo.restype = wintypes.BOOL


def _counters(pid: int):
    handle = _kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        return None
    try:
        pmc = PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
        if not _psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
            return None
        return pmc
    finally:
        _kernel32.CloseHandle(handle)


def peak_working_set(pid: int) -> int | None:
    """Bytes; None when the process is gone or cannot be opened."""
    pmc = _counters(pid)
    return None if pmc is None else int(pmc.PeakWorkingSetSize)


def working_set(pid: int) -> int | None:
    """Bytes; None when the process is gone or cannot be opened."""
    pmc = _counters(pid)
    return None if pmc is None else int(pmc.WorkingSetSize)


if __name__ == "__main__":
    import os

    print("self peak  :", peak_working_set(os.getpid()))
    print("self current:", working_set(os.getpid()))
