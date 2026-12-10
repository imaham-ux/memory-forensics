"""
Core analysis logic (analyze.py aur dashboard dono yahi use karte hain).
Input: Volatility 3 ke JSON outputs. Output: findings (indicators, proof nahi).
"""
import difflib
import hashlib
import ipaddress
import json
from datetime import datetime
from pathlib import Path

PLUGINS = [
    "windows.info",
    "windows.pslist",
    "windows.psscan",
    "windows.pstree",
    "windows.cmdline",
    "windows.netscan",
    "windows.malfind",
]

# Normal Windows process names (lookalike detection ke liye)
KNOWN_NAMES = [
    "svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "winlogon.exe",
    "explorer.exe", "smss.exe", "wininit.exe", "spoolsv.exe", "taskhost.exe",
    "taskhostw.exe", "dwm.exe", "conhost.exe", "lsm.exe", "searchindexer.exe",
]

# In processes ka sirf ek instance hona chahiye
SINGLETONS = ["lsass.exe", "services.exe", "wininit.exe", "winlogon.exe"]

# Expected parent (lowercase). Parent exit ho chuka ho to PPID list mein nahi milega, usse skip karte hain.
EXPECTED_PARENT = {
    "svchost.exe": ["services.exe"],
    "services.exe": ["wininit.exe"],
    "lsass.exe": ["wininit.exe"],
    "lsm.exe": ["wininit.exe"],
}

SHELLS = {"cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe"}

# Documentation IP ranges: demo data mein "external" maane jaate hain
DOC_NETS = [ipaddress.ip_network(n) for n in
            ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def is_external_ip(addr):
    try:
        ip = ipaddress.ip_address(str(addr))
    except ValueError:
        return False
    if any(ip in net for net in DOC_NETS):
        return True
    return not (ip.is_private or ip.is_loopback or ip.is_unspecified
                or ip.is_link_local or ip.is_multicast)


def load_raw_dir(raw_dir):
    """raw_dir/<plugin>.json files padho."""
    data = {}
    for plugin in PLUGINS:
        f = Path(raw_dir) / f"{plugin}.json"
        if f.exists():
            try:
                data[plugin] = json.loads(f.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                data[plugin] = []
        else:
            data[plugin] = []
    return data


def load_meta(path):
    p = Path(path)
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass
    return {}


def _name(p):
    return str(p.get("ImageFileName", "")).lower()


def analyze(data):
    """Returns (findings list, summary dict). Har finding ek indicator hai."""
    findings = []
    pslist = data.get("windows.pslist", [])
    psscan = data.get("windows.psscan", [])
    netscan = data.get("windows.netscan", [])
    malfind = data.get("windows.malfind", [])
    cmdline = data.get("windows.cmdline", [])

    by_pid = {p.get("PID"): p for p in pslist}
    cmd_by_pid = {c.get("PID"): c.get("Args") for c in cmdline}

    def add(category, severity, pid, process, detail):
        findings.append({"Category": category, "Severity": severity, "PID": pid,
                         "Process": process, "Detail": detail,
                         "CmdLine": cmd_by_pid.get(pid, "")})

    # 1. psscan mein hai, pslist mein nahi (hidden ya terminated)
    listed = set(by_pid)
    for p in psscan:
        if p.get("PID") not in listed:
            exited = p.get("ExitTime") not in (None, "", "N/A")
            add("Hidden/terminated process",
                "Low" if exited else "High",
                p.get("PID"), p.get("ImageFileName"),
                "Exit time present (normally terminated)" if exited
                else "No exit time but missing from pslist (possible unlinking/rootkit)")

    # 2. Lookalike names
    for p in pslist:
        n = _name(p)
        if not n or n in KNOWN_NAMES:
            continue
        match = difflib.get_close_matches(n, KNOWN_NAMES, n=1, cutoff=0.82)
        if match:
            add("Lookalike process name", "High", p.get("PID"), p.get("ImageFileName"),
                f"Resembles '{match[0]}'")

    # 3. Singleton duplicates
    for s in SINGLETONS:
        same = [p for p in pslist if _name(p) == s]
        if len(same) > 1:
            for p in same:
                add("Duplicate singleton process", "High", p.get("PID"), p.get("ImageFileName"),
                    f"{len(same)} instances of {s} found (expected 1)")

    # 4. Wrong parent
    for p in pslist:
        n = _name(p)
        if n in EXPECTED_PARENT:
            parent = by_pid.get(p.get("PPID"))
            if parent is None:
                continue
            if _name(parent) not in EXPECTED_PARENT[n]:
                add("Unexpected parent", "High", p.get("PID"), p.get("ImageFileName"),
                    f"Parent is {parent.get('ImageFileName')} (PID {p.get('PPID')}), "
                    f"expected {'/'.join(EXPECTED_PARENT[n])}")

    # 5. Shell se bane processes (context ke saath dekho)
    for p in pslist:
        parent = by_pid.get(p.get("PPID"))
        if parent and _name(parent) in SHELLS and _name(p) not in {"conhost.exe"}:
            add("Spawned by shell/script host", "Medium", p.get("PID"), p.get("ImageFileName"),
                f"Parent: {parent.get('ImageFileName')} (PID {p.get('PPID')})")

    # 6. External network connections
    for c in netscan:
        if is_external_ip(c.get("ForeignAddr", "")):
            add("External connection", "Medium", c.get("PID"), c.get("Owner"),
                f"{c.get('Proto')} {c.get('LocalAddr')}:{c.get('LocalPort')} -> "
                f"{c.get('ForeignAddr')}:{c.get('ForeignPort')} [{c.get('State')}]")

    # 7. malfind (RWX regions). False positives common
    for m in malfind:
        prot = str(m.get("Protection", ""))
        sev = "High" if "EXECUTE_READWRITE" in prot else "Medium"
        add("Possible code injection (malfind)", sev, m.get("PID"), m.get("Process"),
            f"{prot} at {m.get('Start VPN')}-{m.get('End VPN')}; verify manually")

    order = {"High": 0, "Medium": 1, "Low": 2}
    findings.sort(key=lambda f: (order.get(f["Severity"], 3), str(f["PID"])))

    summary = {
        "pslist_count": len(pslist),
        "psscan_count": len(psscan),
        "netscan_count": len(netscan),
        "malfind_count": len(malfind),
        "findings_total": len(findings),
        "high": sum(1 for f in findings if f["Severity"] == "High"),
        "medium": sum(1 for f in findings if f["Severity"] == "Medium"),
        "low": sum(1 for f in findings if f["Severity"] == "Low"),
    }
    return findings, summary


def build_tree_lines(pslist):
    """pslist se parent-child tree (text)."""
    by_pid = {p.get("PID"): p for p in pslist}
    children = {}
    roots = []
    for p in pslist:
        ppid = p.get("PPID")
        if ppid in by_pid and ppid != p.get("PID"):
            children.setdefault(ppid, []).append(p)
        else:
            roots.append(p)
    lines, seen = [], set()

    def walk(p, depth):
        if p.get("PID") in seen:
            return
        seen.add(p.get("PID"))
        lines.append(f"{'    ' * depth}{'└─ ' if depth else ''}{p.get('ImageFileName')} "
                     f"(PID {p.get('PID')}, PPID {p.get('PPID')})")
        for c in sorted(children.get(p.get("PID"), []), key=lambda x: x.get("PID", 0)):
            walk(c, depth + 1)

    for r in sorted(roots, key=lambda x: x.get("PID", 0)):
        walk(r, 0)
    return lines


def build_report_md(meta, data, findings, summary):
    L = ["# Memory Forensics Analysis Report\n"]
    L.append(f"- **Generated:** {datetime.now():%Y-%m-%d %H:%M}")
    L.append(f"- **Image:** `{meta.get('image_name', 'unknown')}` "
             f"({meta.get('image_size', 0):,} bytes)")
    L.append(f"- **SHA-256:** `{meta.get('sha256', 'n/a')}`")
    L.append(f"- **Source / authorization:** {meta.get('source', 'n/a')}")
    L.append("- **Tool:** Volatility 3\n")

    L.append("## 1. Summary")
    L.append(f"- pslist processes: {summary['pslist_count']}")
    L.append(f"- psscan processes: {summary['psscan_count']}")
    L.append(f"- netscan entries: {summary['netscan_count']}")
    L.append(f"- malfind hits: {summary['malfind_count']}")
    L.append(f"- Indicators flagged: {summary['findings_total']} "
             f"(High {summary['high']}, Medium {summary['medium']}, Low {summary['low']})\n")

    L.append("## 2. Indicators")
    if findings:
        L.append("| Severity | Category | PID | Process | Detail |\n|---|---|---|---|---|")
        for f in findings:
            L.append(f"| {f['Severity']} | {f['Category']} | {f['PID']} | {f['Process']} | {f['Detail']} |")
    else:
        L.append("No indicators flagged by the automated rules.")

    L.append("\n## 3. Process tree (from pslist)")
    L.append("```")
    L.extend(build_tree_lines(data.get("windows.pslist", [])))
    L.append("```")

    L.append("\n## 4. Limitations")
    for t in [
        "Flags are indicators, not proof; every item needs manual validation.",
        "malfind has false positives (browsers, JIT, security tools).",
        "psscan-only entries are often normally exited processes.",
        "RAM is a snapshot of one moment; older activity may be overwritten.",
        "Acquisition tools alter memory slightly (tool footprint).",
        "Results depend on correct OS/symbol detection by Volatility.",
        "Rules are heuristics and can miss advanced or anti-forensic malware.",
    ]:
        L.append(f"- {t}")
    return "\n".join(L)
