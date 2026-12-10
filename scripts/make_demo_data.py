#!/usr/bin/env python3
"""
SYNTHETIC (nakli) demo data banata hai taaki dashboard bina memory image ke test ho sake.
YE REAL INVESTIGATION KA DATA NAHI HAI. Presentation mein ise real finding bata kar mat dikhana.
"""
import json
from pathlib import Path

out = Path("demo_data")
out.mkdir(exist_ok=True)


def proc(pid, ppid, name, ct, et=None):
    return {"PID": pid, "PPID": ppid, "ImageFileName": name, "Threads": 5, "Handles": 100,
            "SessionId": 1, "Wow64": False, "CreateTime": ct, "ExitTime": et}


pslist = [
    proc(4, 0, "System", "2026-01-10T08:00:00+00:00"),
    proc(256, 4, "smss.exe", "2026-01-10T08:00:02+00:00"),
    proc(380, 372, "csrss.exe", "2026-01-10T08:00:05+00:00"),
    proc(420, 372, "wininit.exe", "2026-01-10T08:00:06+00:00"),
    proc(480, 420, "services.exe", "2026-01-10T08:00:07+00:00"),
    proc(488, 420, "lsass.exe", "2026-01-10T08:00:07+00:00"),
    proc(600, 480, "svchost.exe", "2026-01-10T08:00:09+00:00"),
    proc(1200, 1180, "explorer.exe", "2026-01-10T08:01:10+00:00"),
    proc(2100, 1200, "cmd.exe", "2026-01-10T09:15:00+00:00"),
    proc(2240, 2100, "svch0st.exe", "2026-01-10T09:15:30+00:00"),
    proc(2300, 1200, "notepad.exe", "2026-01-10T09:20:00+00:00"),
    proc(3000, 1200, "chrome.exe", "2026-01-10T09:30:00+00:00"),
    proc(3300, 2240, "lsass.exe", "2026-01-10T09:16:10+00:00"),
]
psscan = pslist + [
    proc(2500, 1200, "payload.exe", "2026-01-10T09:10:00+00:00", "2026-01-10T09:14:00+00:00"),
    proc(2600, 1200, "hidden_tool.exe", "2026-01-10T09:12:00+00:00", None),
]
cmdline = [
    {"PID": 2100, "Process": "cmd.exe", "Args": "C:\\Windows\\system32\\cmd.exe"},
    {"PID": 2240, "Process": "svch0st.exe", "Args": "C:\\Users\\Public\\svch0st.exe -connect"},
    {"PID": 2300, "Process": "notepad.exe", "Args": "notepad.exe notes.txt"},
]


def net(proto, la, lp, fa, fp, state, pid, owner):
    return {"Proto": proto, "LocalAddr": la, "LocalPort": lp, "ForeignAddr": fa,
            "ForeignPort": fp, "State": state, "PID": pid, "Owner": owner}


netscan = [
    net("TCPv4", "192.168.1.20", 49200, "203.0.113.50", 4444, "ESTABLISHED", 2240, "svch0st.exe"),
    net("TCPv4", "192.168.1.20", 49300, "198.51.100.7", 443, "ESTABLISHED", 3000, "chrome.exe"),
    net("TCPv4", "0.0.0.0", 135, "0.0.0.0", 0, "LISTENING", 600, "svchost.exe"),
    net("TCPv4", "192.168.1.20", 49400, "192.168.1.1", 53, "ESTABLISHED", 3000, "chrome.exe"),
]
malfind = [
    {"PID": 2240, "Process": "svch0st.exe", "Start VPN": 4194304, "End VPN": 4198399,
     "Protection": "PAGE_EXECUTE_READWRITE"},
    {"PID": 3000, "Process": "chrome.exe", "Start VPN": 8388608, "End VPN": 8392703,
     "Protection": "PAGE_EXECUTE_READWRITE"},
]
info = [{"Variable": "NTBuildLab", "Value": "7601.synthetic-demo"}]

for name, obj in {"windows.pslist": pslist, "windows.psscan": psscan,
                  "windows.cmdline": cmdline, "windows.netscan": netscan,
                  "windows.malfind": malfind, "windows.info": info,
                  "windows.pstree": []}.items():
    (out / f"{name}.json").write_text(json.dumps(obj, indent=2), encoding="utf-8")

(out / "meta.json").write_text(json.dumps({
    "image_name": "SYNTHETIC_DEMO (no real image)", "image_size": 0,
    "sha256": "n/a (synthetic data)",
    "source": "Synthetic demo data for testing the dashboard. NOT a real case."}, indent=2))
print("Demo data created in demo_data/")
