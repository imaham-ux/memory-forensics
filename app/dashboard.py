"""
Memory Forensics Dashboard (Streamlit).
Run from the project root:  streamlit run app/dashboard.py

Uses only real analysis output (output/raw, output/meta.json, output/report.md,
docs/chain_of_custody.csv). There is no demo data and no fallback data.
"""
import html
import ipaddress
import json
import re
import sys
from datetime import datetime
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

APP_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(APP_DIR))
import data_loader as dl  # noqa: E402
import ui_theme as ui  # noqa: E402

fc = dl.fc
C = ui.C
DISCLAIMER = "Automated findings are indicators, not proof of malicious activity. Manual validation is required."
PAGES = ["Overview", "Evidence Information", "System Information", "Process Analysis",
         "Process Tree", "Network Analysis", "Memory Injection Analysis", "Windows Services",
         "DLL Analysis", "Indicators & Findings", "Chain of Custody", "Final Report"]

st.set_page_config(page_title="Memory Forensics Dashboard", page_icon="🧠", layout="wide")
ui.inject_css()


# ------------------------------------------------------------------ helpers
def show_df(df, styler=None, height=None):
    kw = {"hide_index": True}
    if height:
        kw["height"] = height
    try:
        st.dataframe(styler if styler is not None else df, width="stretch", **kw)
    except Exception:
        st.dataframe(styler if styler is not None else df, use_container_width=True, **kw)


def show_chart(fig):
    try:
        st.plotly_chart(fig, width="stretch")
    except Exception:
        st.plotly_chart(fig, use_container_width=True)


def clean_time(v):
    if v is None or str(v).strip() in ("", "N/A", "None", "nan"):
        return "—"
    return str(v).replace("T", " ").replace("+00:00", " UTC")


def to_int(series):
    return pd.to_numeric(series, errors="coerce").astype("Int64")


def sev_style(df, col="Severity"):
    def f(v):
        c = ui.SEV_COLORS.get(v)
        return f"background-color:{c}33;color:{c};font-weight:600" if c else ""
    try:
        try:
            return df.style.map(f, subset=[col])
        except AttributeError:
            return df.style.applymap(f, subset=[col])
    except Exception:
        return None


def row_style(df, col, colors):
    def f(row):
        c = colors.get(row[col])
        return [f"background-color:{c}26" if c else ""] * len(row)
    try:
        return df.style.apply(f, axis=1)
    except Exception:
        return None


def missing_warning(plugin):
    status = STATUS.set_index("Plugin").loc[plugin, "Status"]
    if status != "ok":
        ui.note(f"Source output/raw/{plugin}.json is {status}. Results on this page may be incomplete.", "warn")
    return status == "ok"


def raw_viewer(label, path, language="text", limit=300_000):
    path = Path(path)
    if not path.exists():
        return
    with st.expander(label):
        text = dl.read_text_auto(path)
        if len(text) > limit:
            st.caption(f"Showing the first {limit:,} of {len(text):,} characters. Use the download button for the full file.")
        st.code(text[:limit], language=language)
        st.download_button("Download raw file", text, path.name, key=f"dl_{path.name}_{label}")


def classify_addr(a):
    s = str(a).strip()
    if s in ("", "*", "-", "N/A", "None", "nan"):
        return "Not applicable"
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return "Unparsed"
    if ip.is_unspecified:
        return "Wildcard"
    if ip.is_loopback:
        return "Loopback"
    if ip.is_link_local:
        return "Link-local"
    if ip.is_multicast:
        return "Multicast"
    return "Private" if ip.is_private else "Public"


def proc_frame(rows):
    df = pd.DataFrame(rows)
    out = pd.DataFrame()
    out["PID"] = to_int(df["PID"]) if "PID" in df else pd.Series(dtype="Int64")
    out["PPID"] = to_int(df["PPID"]) if "PPID" in df else pd.Series(dtype="Int64")
    out["Process Name"] = df["ImageFileName"].astype(str) if "ImageFileName" in df else ""
    out["Start Time"] = df["CreateTime"].map(clean_time) if "CreateTime" in df else "—"
    out["Exit Time"] = df["ExitTime"].map(clean_time) if "ExitTime" in df else "—"
    return out


# ------------------------------------------------------------------ load real data
STATUS = dl.source_status()
DATA = dl.load_plugin_data()
META = dl.load_meta()
CUSTODY, CUSTODY_ERR = dl.load_custody()

if not any(DATA.values()):
    st.error("No forensic analysis results were found, so the dashboard cannot display anything.")
    st.markdown(f"""Expected files in `{dl.RAW_DIR}`, for example `windows.pslist.json`.
Run the analysis first, then reload this page:

```
python scripts/analyze.py evidence/<your_image>.raw --source "<source description>"
```""")
    show_df(STATUS.drop(columns=["Plugin"]))
    st.stop()

FINDINGS, SUMMARY = fc.analyze(DATA)
PSLIST, PSSCAN = DATA["windows.pslist"], DATA["windows.psscan"]
NETSCAN, MALFIND = DATA["windows.netscan"], DATA["windows.malfind"]
CMD_BY_PID = {c.get("PID"): c.get("Args") for c in DATA["windows.cmdline"]}
INFO = {str(r.get("Variable")): r.get("Value") for r in DATA["windows.info"] if isinstance(r, dict)}
HASH_CUR, HASH_RESULTS, HASH_STATUS, HASH_KIND = dl.verify_hash(META, CUSTODY)
n_ok = int((STATUS["Status"] == "ok").sum())
ANALYSIS_STATE = "Completed" if n_ok == len(STATUS) else f"Partial ({n_ok}/{len(STATUS)} sources)"
ts = dl.last_analysis_time()
ANALYSIS_TIME = datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else "n/a"
SVC_FILE = dl.RAW_DIR / "windows_svcscan.txt"
SERVICES = dl.parse_services(str(SVC_FILE), dl._mtime(SVC_FILE)) if SVC_FILE.exists() else pd.DataFrame()


def services_for_pid(pid):
    if SERVICES.empty:
        return SERVICES
    return SERVICES[SERVICES["PID"].astype(str).str.strip() == str(pid)]


# ------------------------------------------------------------------ sidebar
try:
    from importlib.metadata import version as _v
    VOL_VERSION = _v("volatility3")
except Exception:
    VOL_VERSION = "unknown"

with st.sidebar:
    st.markdown('<div class="brand"><div class="logo">M</div><div><div class="t1">Memory Forensics</div>'
                '<div class="t2">RAM investigation console</div></div></div>', unsafe_allow_html=True)
    page = st.radio("Navigation", PAGES, label_visibility="collapsed")
    st.markdown(f'<div class="side-info"><b>Application:</b> Memory Forensics<br>'
                f'<b>Tool:</b> Volatility {ui.esc(VOL_VERSION)}<br>'
                f'<b>Evidence:</b> {ui.esc(META.get("image_name", "unknown"))}<br>'
                f'<b>Evidence status:</b> {ui.esc(HASH_STATUS)}<br>'
                f'<b>Analysis:</b> {ui.esc(ANALYSIS_STATE)}<br>'
                f'<b>Dashboard version:</b> 1.0</div>', unsafe_allow_html=True)


# ------------------------------------------------------------------ pages
def page_overview():
    os_name, _ = os_summary()
    st.markdown(f"""<div class="hero"><h1>Memory Forensics Dashboard</h1>
<div class="sub">RAM Analysis and Investigation</div><div class="meta">
<span>Evidence: <b>{ui.esc(META.get('image_name', 'unknown'))}</b></span>
<span>Analysis status: <b>{ui.esc(ANALYSIS_STATE)}</b></span>
<span>Last analysis: <b>{ui.esc(ANALYSIS_TIME)}</b></span>
<span>Operating system: <b>{ui.esc(os_name)}</b></span></div></div>""", unsafe_allow_html=True)

    ui.kpi_row([("Total Processes", SUMMARY["pslist_count"], "Entries in pslist", None),
                ("Scanned Processes", SUMMARY["psscan_count"], "Entries in psscan", None),
                ("Network Entries", SUMMARY["netscan_count"], "Records in netscan", None),
                ("Memory Findings", SUMMARY["malfind_count"], "Regions reported by malfind", None)])
    ui.kpi_row([("Total Indicators", SUMMARY["findings_total"], "Automated, need manual review", C["accent"]),
                ("High", SUMMARY["high"], "Severity", C["high"]),
                ("Medium", SUMMARY["medium"], "Severity", C["medium"]),
                ("Low", SUMMARY["low"], "Severity", C["low"])])

    c1, c2 = st.columns(2)
    with c1:
        sev = {k: SUMMARY[k.lower()] for k in ("High", "Medium", "Low") if SUMMARY[k.lower()]}
        if sev:
            fig = px.pie(names=list(sev), values=list(sev.values()), hole=0.62,
                         color=list(sev), color_discrete_map=ui.SEV_COLORS, title="Severity Distribution")
            show_chart(ui.style_chart(fig))
        else:
            ui.note("Severity Distribution: no indicators were flagged by the automated rules.")
    with c2:
        if PSLIST:
            counts = pd.DataFrame(PSLIST)["ImageFileName"].value_counts().head(15).sort_values()
            fig = px.bar(x=counts.values, y=counts.index, orientation="h", title="Process Distribution (top 15 names in pslist)",
                         labels={"x": "Instances", "y": ""}, color_discrete_sequence=[C["accent"]])
            show_chart(ui.style_chart(fig))
        else:
            ui.note("Process Distribution: pslist data is not available.", "warn")
    c3, c4 = st.columns(2)
    with c3:
        if NETSCAN:
            proto = pd.DataFrame(NETSCAN)["Proto"].astype(str).value_counts()
            fig = px.pie(names=proto.index, values=proto.values, hole=0.62, title="Network Protocol Distribution",
                         color_discrete_sequence=[C["accent"], C["accent2"], "#818CF8", C["medium"]])
            show_chart(ui.style_chart(fig))
        else:
            ui.note("Network Protocol Distribution: netscan data is not available.", "warn")
    with c4:
        if FINDINGS:
            cat = pd.DataFrame(FINDINGS)["Category"].value_counts().sort_values()
            fig = px.bar(x=cat.values, y=cat.index, orientation="h", title="Forensic Findings by Category",
                         labels={"x": "Indicators", "y": ""}, color_discrete_sequence=[C["accent2"]])
            show_chart(ui.style_chart(fig))
        else:
            ui.note("Findings by Category: no indicators were flagged.")
    with st.expander("Data source status"):
        show_df(STATUS.drop(columns=["Plugin"]))


def os_summary():
    names = {("6", "1"): "Windows 7 / Server 2008 R2", ("6", "2"): "Windows 8 / Server 2012",
             ("6", "3"): "Windows 8.1 / Server 2012 R2", ("10", "0"): "Windows 10 / 11 / Server 2016+",
             ("6", "0"): "Windows Vista / Server 2008", ("5", "1"): "Windows XP"}
    major = str(INFO.get("NtMajorVersion", INFO.get("PE MajorOperatingSystemVersion", ""))).strip()
    minor = str(INFO.get("NtMinorVersion", INFO.get("PE MinorOperatingSystemVersion", ""))).strip()
    build = None
    m = re.match(r"^\d+\.(\d+)", str(INFO.get("Major/Minor", "")))
    if m:
        build = m.group(1)
    if not major:
        return "Not reported", build
    name = names.get((major, minor), f"Windows NT {major}.{minor}")
    if build == "7601":
        name += " SP1"
    return name, build


def page_evidence():
    ui.page_header("Evidence Information", "Details and integrity status of the analysed memory image")
    name = META.get("image_name", "Not recorded")
    size = META.get("image_size")
    ui.info_card([("Evidence name", name), ("Source", META.get("source", "Not recorded")),
                  ("File size", f"{int(size):,} bytes" if size else "Not recorded"),
                  ("Hash algorithm", "SHA-256"), ("Analysis tool", f"Volatility {VOL_VERSION}"),
                  ("Analysis timestamp", ANALYSIS_TIME)])
    st.markdown("**SHA-256 hash**")
    if HASH_CUR:
        st.code(HASH_CUR, language=None)
        st.caption("Use the copy icon at the top right of the box to copy the hash.")
    else:
        ui.note("output/meta.json does not contain a SHA-256 hash.", "warn")

    st.markdown("**Hash verification**")
    ui.note(f"Verification status: {HASH_STATUS}", HASH_KIND)
    if HASH_RESULTS:
        show_df(pd.DataFrame(HASH_RESULTS))
    img = dl.EVIDENCE_DIR / name
    if img.exists():
        if st.button("Recompute SHA-256 from the evidence file now"):
            with st.spinner("Hashing the evidence file, this can take a moment..."):
                fresh = dl.sha256_file(img)
            same = fresh == HASH_CUR
            ui.note(f"Recomputed: {fresh}. {'Identical to the hash stored at analysis time.' if same else 'DIFFERENT from the hash stored at analysis time.'}",
                    "good" if same else "bad")
    else:
        ui.note(f"The evidence file evidence/{name} is not present on this machine, so it cannot be re-hashed here.", "warn")
    ui.note("A matching hash shows that the file is unchanged since the hash was recorded. "
            "It does not by itself establish where the evidence originally came from.")


def page_system():
    ui.page_header("System Information", "Operating system and kernel details reported by windows.info")
    if not missing_warning("windows.info") or not INFO:
        return
    os_name, build = os_summary()
    arch = str(INFO.get("Is64Bit", "")).lower()
    arch = "64-bit" if arch == "true" else "32-bit" if arch == "false" else "Not reported"
    machines = {"34404": "AMD64 (x64)", "332": "x86 (i386)", "43620": "ARM64"}
    mach = str(INFO.get("MachineType", INFO.get("PE Machine", ""))).strip()
    cpus = INFO.get("KeNumberProcessors", "Not reported")
    ui.info_card([("Operating system (derived)", os_name), ("Build", build or "Not reported"),
                  ("Architecture", arch), ("Kernel base", INFO.get("Kernel Base", "Not reported")),
                  ("Directory table base (DTB)", INFO.get("DTB", "Not reported")),
                  ("System root", INFO.get("NtSystemRoot", "Not reported")),
                  ("System time", clean_time(INFO.get("SystemTime"))),
                  ("Processors", f"{cpus} logical, {machines.get(mach, mach or 'machine type not reported')}")])
    ui.note("The operating system name is derived from the reported NT version and build number.")
    st.markdown("**All fields reported by windows.info**")
    show_df(pd.DataFrame({"Field": list(INFO), "Value": [str(v) for v in INFO.values()]}))
    raw_viewer("View raw windows.info.json", dl.RAW_DIR / "windows.info.json", "json")


def page_process():
    ui.page_header("Process Analysis", "Process lists from pslist and psscan, with a comparison view")
    missing_warning("windows.pslist")
    missing_warning("windows.psscan")
    pl = proc_frame(PSLIST) if PSLIST else pd.DataFrame()
    ps = proc_frame(PSSCAN) if PSSCAN else pd.DataFrame()
    view = st.radio("View", ["pslist", "psscan", "Compare pslist and psscan"], horizontal=True)
    c1, c2 = st.columns([3, 1])
    q = c1.text_input("Search by process name")
    pidq = c2.text_input("Filter by PID")
    if view == "pslist":
        df, styler_colors = pl, None
    elif view == "psscan":
        df, styler_colors = ps, None
    else:
        if pl.empty and ps.empty:
            return
        listed, scanned = set(pl["PID"].dropna()) if not pl.empty else set(), set(ps["PID"].dropna()) if not ps.empty else set()
        base = pd.concat([ps, pl[~pl["PID"].isin(scanned)]]) if not pl.empty else ps
        base = base.drop_duplicates("PID").copy()
        def where(pid):
            return "In both" if pid in listed and pid in scanned else "psscan only" if pid in scanned else "pslist only"
        def note_for(r):
            if r["Source"] == "In both":
                return ""
            if r["Source"] == "psscan only":
                return ("Exit time recorded: the process had terminated." if r["Exit Time"] != "—"
                        else "No exit time recorded and absent from pslist: verify manually.")
            return "Present in pslist only."
        base.insert(0, "Source", base["PID"].map(where))
        base["Note"] = base.apply(note_for, axis=1)
        df = base
        styler_colors = {"psscan only": C["medium"], "pslist only": C["accent"]}
        m = st.columns(3)
        m[0].metric("In both", int((df["Source"] == "In both").sum()))
        m[1].metric("psscan only", int((df["Source"] == "psscan only").sum()))
        m[2].metric("pslist only", int((df["Source"] == "pslist only").sum()))
        ui.note("A process that appears in psscan but not in pslist may have terminated normally or may have been unlinked. "
                "It is an entry to investigate, not a malware classification.", "warn")
    if df.empty:
        st.info("No records to display for this view.")
        return
    if q:
        df = df[df["Process Name"].str.contains(q, case=False, na=False)]
    if pidq.strip():
        df = df[df["PID"].astype(str).str.contains(pidq.strip(), na=False)]
    st.caption(f"{len(df)} record(s). Click a column header to sort.")
    show_df(df, row_style(df, "Source", styler_colors) if styler_colors else None, height=520)
    raw_viewer("View raw windows.pslist.json", dl.RAW_DIR / "windows.pslist.json", "json")


def tree_nodes():
    rows = DATA["windows.pstree"]
    if rows and any("__children" in r for r in rows if isinstance(r, dict)):
        def conv(r):
            return {"pid": r.get("PID"), "ppid": r.get("PPID"), "name": r.get("ImageFileName") or r.get("Name") or "?",
                    "created": r.get("CreateTime"), "children": [conv(c) for c in r.get("__children", [])]}
        return [conv(r) for r in rows], "windows.pstree.json"
    nodes = {p.get("PID"): {"pid": p.get("PID"), "ppid": p.get("PPID"), "name": p.get("ImageFileName") or "?",
                            "created": p.get("CreateTime"), "children": []} for p in PSLIST}
    roots = []
    for n in nodes.values():
        parent = nodes.get(n["ppid"])
        (parent["children"] if parent and parent is not n else roots).append(n)
    return roots, "windows.pslist.json (built from PID/PPID)"


def page_tree():
    ui.page_header("Process Tree", "Parent and child process relationships")
    if not PSLIST and not DATA["windows.pstree"]:
        ui.note("Neither pstree nor pslist data is available.", "warn")
        return
    roots, src = tree_nodes()
    st.caption(f"Tree source: {src}")
    flagged = {}
    order = {"High": 3, "Medium": 2, "Low": 1}
    for f in FINDINGS:
        if order.get(f["Severity"], 0) > order.get(flagged.get(f["PID"], ""), 0):
            flagged[f["PID"]] = f["Severity"]
    flat = {}
    def walk(n):
        flat[n["pid"]] = n
        for c in n["children"]:
            walk(c)
    for r in roots:
        walk(r)
    c1, c2 = st.columns([3, 1])
    options = ["(none)"] + [f"{n['name']} (PID {pid})" for pid, n in sorted(flat.items(), key=lambda x: str(x[0]))]
    choice = c1.selectbox("Highlight a process", options)
    open_all = c2.toggle("Expand all branches", value=False)
    sel = None
    if choice != "(none)":
        sel = int(re.search(r"PID (\d+)\)$", choice).group(1))

    def render(n, depth):
        kids = [render(c, depth + 1) for c in n["children"]]
        has_sel = n["pid"] == sel or any(k[1] for k in kids)
        cmd = CMD_BY_PID.get(n["pid"])
        color = ui.SEV_COLORS.get(flagged.get(n["pid"]))
        dot = f'<span class="dot" style="background:{color}"></span>' if color else ""
        label = (f'{dot}<span class="nm">{ui.esc(n["name"])}</span>'
                 f'<span class="mt">PID {ui.esc(n["pid"])} · PPID {ui.esc(n["ppid"])}</span>'
                 + (f'<span class="cmd">{ui.esc(cmd)}</span>' if cmd else ""))
        cls = "sel" if n["pid"] == sel else ""
        if kids:
            op = " open" if (depth == 0 or open_all or has_sel) else ""
            return (f'<details{op}><summary class="{cls}">{label}</summary>{"".join(k[0] for k in kids)}</details>', has_sel)
        return (f'<div class="leaf {cls}">{label}</div>', has_sel)

    st.markdown('<div class="card pt">' + "".join(render(r, 0)[0] for r in roots) + "</div>", unsafe_allow_html=True)
    st.caption("Coloured dots mark processes with at least one automated indicator (red High, amber Medium, green Low).")
    if sel is not None and sel in flat:
        n = flat[sel]
        parent = next((p for p in flat.values() if any(c["pid"] == sel for c in p["children"])), None)
        ui.info_card([("Process", n["name"]), ("PID / PPID", f"{n['pid']} / {n['ppid']}"),
                      ("Parent", f"{parent['name']} (PID {parent['pid']})" if parent else "Not found in the list"),
                      ("Children", ", ".join(c["name"] for c in n["children"]) or "None"),
                      ("Start time", clean_time(n["created"])),
                      ("Command line", CMD_BY_PID.get(sel) or "Not available")])
        related = [f for f in FINDINGS if f["PID"] == sel]
        if related:
            st.markdown("**Automated indicators for this process**")
            show_df(pd.DataFrame(related)[["Severity", "Category", "Detail"]])
            ui.note(DISCLAIMER, "warn")


def page_network():
    ui.page_header("Network Analysis", "Connections and listening sockets reported by netscan")
    if not missing_warning("windows.netscan") or not NETSCAN:
        return
    raw = pd.DataFrame(NETSCAN)
    df = pd.DataFrame({
        "Protocol": raw.get("Proto", ""), "Local Address": raw.get("LocalAddr", ""),
        "Local Port": to_int(raw.get("LocalPort", pd.Series(dtype=object))),
        "Foreign Address": raw.get("ForeignAddr", ""),
        "Foreign Port": to_int(raw.get("ForeignPort", pd.Series(dtype=object))),
        "State": raw.get("State", "").fillna("").astype(str).replace("", "—"),
        "PID": to_int(raw.get("PID", pd.Series(dtype=object))),
        "Process Owner": raw.get("Owner", "").fillna("Unknown").astype(str)})
    df["Local Scope"] = df["Local Address"].map(classify_addr)
    df["Foreign Scope"] = df["Foreign Address"].map(classify_addr)
    df["Family"] = df["Protocol"].astype(str).str.upper().str.replace(r"V[46]$", "", regex=True)
    ui.kpi_row([("Total entries", len(df), "netscan records", None),
                ("Listening", int((df["State"] == "LISTENING").sum()), "TCP listeners", None),
                ("Established", int((df["State"] == "ESTABLISHED").sum()), "TCP connections", None),
                ("Public foreign IPs", int((df["Foreign Scope"] == "Public").sum()), "Not automatically malicious", C["medium"])])
    ui.note("Listening ports and public IP addresses are normal in many situations and are not classified as malicious automatically.")

    c1, c2, c3 = st.columns(3)
    with c1:
        fam = df["Family"].value_counts()
        show_chart(ui.style_chart(px.pie(names=fam.index, values=fam.values, hole=0.6, title="TCP vs UDP",
                                         color_discrete_sequence=[C["accent"], C["accent2"], "#818CF8"]), 280))
    with c2:
        stc = df["State"].value_counts().sort_values()
        show_chart(ui.style_chart(px.bar(x=stc.values, y=stc.index, orientation="h", title="Connection states",
                                         labels={"x": "Entries", "y": ""}, color_discrete_sequence=[C["accent2"]]), 280))
    with c3:
        byp = df["Process Owner"].value_counts().head(12).sort_values()
        show_chart(ui.style_chart(px.bar(x=byp.values, y=byp.index, orientation="h", title="Connections by process",
                                         labels={"x": "Entries", "y": ""}, color_discrete_sequence=[C["accent"]]), 280))

    listen = df[df["State"] == "LISTENING"].copy()
    if not listen.empty:
        st.markdown("**Listening services by process**")
        simple = {7, 9, 13, 17, 19}
        g = listen.groupby(["Process Owner", "PID"], dropna=False)["Local Port"].agg(
            lambda s: sorted({int(x) for x in s.dropna()})).reset_index()
        g["Listening Ports"] = g["Local Port"].map(lambda p: ", ".join(map(str, p)))
        g["Investigation item"] = g["Local Port"].map(
            lambda p: "Simple TCP/IP service ports" if simple & set(p) else "")
        show_df(g[["Process Owner", "PID", "Listening Ports", "Investigation item"]])
        for _, r in g[g["Investigation item"] != ""].iterrows():
            ui.note(f"Investigation item: {r['Process Owner']} (PID {r['PID']}) is listening on ports {r['Listening Ports']}. "
                    "Ports 7, 9, 13, 17 and 19 are conventionally used by the Simple TCP/IP Services (echo, discard, daytime, "
                    "quote of the day, chargen). This needs verification, and is not a confirmed malicious connection.", "warn")

    st.markdown("**All network records**")
    f1, f2, f3, f4 = st.columns(4)
    proto = f1.multiselect("Protocol", sorted(df["Protocol"].astype(str).unique()))
    state = f2.multiselect("State", sorted(df["State"].unique()))
    scope = f3.multiselect("Foreign address scope", sorted(df["Foreign Scope"].unique()))
    q = f4.text_input("Search process or PID")
    if proto:
        df = df[df["Protocol"].isin(proto)]
    if state:
        df = df[df["State"].isin(state)]
    if scope:
        df = df[df["Foreign Scope"].isin(scope)]
    if q:
        df = df[df["Process Owner"].str.contains(q, case=False, na=False) | df["PID"].astype(str).str.contains(q, na=False)]
    show_df(df.drop(columns=["Family"]), height=480)
    raw_viewer("View raw windows.netscan.json", dl.RAW_DIR / "windows.netscan.json", "json")


def page_malfind():
    ui.page_header("Memory Injection Analysis", "Executable memory regions reported by malfind")
    if not missing_warning("windows.malfind"):
        return
    if not MALFIND:
        ui.note("malfind reported no suspicious regions in this image.", "good")
    else:
        ui.note("RWX (PAGE_EXECUTE_READWRITE) memory permissions are indicators that require investigation. "
                "They are not proof of code injection or malware; browsers, JIT engines and security products also use such regions.", "warn")
        rows = []
        for m in MALFIND:
            s, e = m.get("Start VPN"), m.get("End VPN")
            hexs = lambda v: hex(v) if isinstance(v, int) else str(v)
            size = (e - s + 1) if isinstance(s, int) and isinstance(e, int) else None
            hd = str(m.get("Hexdump") or "").splitlines()
            rows.append({"PID": m.get("PID"), "Process": m.get("Process"), "Start VPN": hexs(s), "End VPN": hexs(e),
                         "Protection": m.get("Protection"), "Region Size": f"{size:,} bytes" if size else "n/a",
                         "Hex Preview": hd[0] if hd else "n/a"})
        df = pd.DataFrame(rows)
        c1, c2, c3 = st.columns(3)
        prot = c1.multiselect("Protection", sorted(df["Protection"].astype(str).unique()))
        procs = c2.multiselect("Process", sorted(df["Process"].astype(str).unique()))
        rwx = c3.toggle("Only PAGE_EXECUTE_READWRITE", value=False)
        mask = pd.Series(True, index=df.index)
        if prot:
            mask &= df["Protection"].isin(prot)
        if procs:
            mask &= df["Process"].isin(procs)
        if rwx:
            mask &= df["Protection"].astype(str).str.contains("EXECUTE_READWRITE")
        view = df[mask]
        def hl(v):
            return f"background-color:{C['high']}33;color:{C['high']};font-weight:600" if "EXECUTE_READWRITE" in str(v) else ""
        try:
            try:
                sty = view.style.map(hl, subset=["Protection"])
            except AttributeError:
                sty = view.style.applymap(hl, subset=["Protection"])
        except Exception:
            sty = None
        st.caption(f"{len(view)} of {len(df)} region(s). RWX regions are highlighted.")
        show_df(view, sty, height=380)
        st.markdown("**Region details**")
        for idx in list(view.index)[:60]:
            m, r = MALFIND[idx], rows[idx]
            with st.expander(f"{r['Process']} (PID {r['PID']}) · {r['Start VPN']} to {r['End VPN']} · {r['Protection']}"):
                info = [("Process", r["Process"]), ("PID", r["PID"]), ("Protection", r["Protection"]),
                        ("Region size", r["Region Size"]), ("Commit charge", m.get("CommitCharge", "n/a")),
                        ("Private memory", m.get("PrivateMemory", "n/a")),
                        ("Command line", CMD_BY_PID.get(m.get("PID")) or "Not available")]
                svc = services_for_pid(m.get("PID"))
                if not svc.empty:
                    info.append(("Services hosted by this process", ", ".join(svc["Service Name"].astype(str).head(12))))
                ui.info_card(info)
                if m.get("Hexdump"):
                    st.markdown("Hexadecimal preview")
                    st.code(str(m["Hexdump"]), language=None)
                if m.get("Disasm"):
                    st.markdown("Disassembly preview")
                    st.code(str(m["Disasm"]), language=None)
                ui.note("Potential indicator only. Manual investigation is required before drawing any conclusion.", "warn")
        if len(view) > 60:
            st.caption("Details are shown for the first 60 regions. Use the filters to narrow the list.")
    raw_viewer("View raw windows.malfind.json", dl.RAW_DIR / "windows.malfind.json", "json")
    vads = dl.pid_files("windows_vadinfo")
    if vads:
        pid = st.selectbox("Raw VAD information for PID", list(vads))
        raw_viewer(f"View raw {vads[pid].name}", vads[pid])


def page_services():
    ui.page_header("Windows Services", "Services reported by windows.svcscan")
    if not SVC_FILE.exists():
        ui.note("output/raw/windows_svcscan.txt was not found, so no service data can be displayed.", "warn")
        return
    if SERVICES.empty:
        ui.note("windows_svcscan.txt exists but its table could not be parsed. The raw output is shown below instead.", "warn")
        raw_viewer("View raw windows_svcscan.txt", SVC_FILE)
        return
    df = SERVICES
    ui.kpi_row([("Services", len(df), "Records parsed", None),
                ("Running", int((df["State"].str.upper().str.contains("RUNNING")).sum()), "Current state", C["low"]),
                ("Stopped", int((df["State"].str.upper().str.contains("STOPPED")).sum()), "Current state", None)])
    c1, c2, c3, c4 = st.columns([2, 1, 1, 1])
    q = c1.text_input("Search name, display name or path")
    st_sel = c2.multiselect("State", sorted(df["State"].unique()))
    start_sel = c3.multiselect("Start type", sorted(df["Start Type"].unique()))
    pid_q = c4.text_input("PID")
    if q:
        mask = df[["Service Name", "Display Name", "Binary Path"]].apply(lambda c: c.str.contains(q, case=False, na=False)).any(axis=1)
        df = df[mask]
    if st_sel:
        df = df[df["State"].isin(st_sel)]
    if start_sel:
        df = df[df["Start Type"].isin(start_sel)]
    if pid_q.strip():
        df = df[df["PID"].astype(str).str.contains(pid_q.strip(), na=False)]
    show_df(df, height=460)
    st.markdown("**Service spotlight**")
    names = list(SERVICES["Service Name"])
    default = next((i for i, n in enumerate(names) if n.lower() == "windefend"), 0)
    pick = st.selectbox("Inspect a service (WinDefend is selected when present)", names, index=default)
    svc = SERVICES[SERVICES["Service Name"] == pick].iloc[0]
    pid = pd.to_numeric(svc["PID"], errors="coerce")
    ui.info_card([(k, svc[k] or "—") for k in ["Service Name", "Display Name", "State", "Start Type", "Binary Path"]])
    if pd.notna(pid):
        proc = next((p for p in PSLIST if p.get("PID") == int(pid)), None)
        if proc:
            ui.info_card([("Hosting process", proc.get("ImageFileName")), ("PID / PPID", f"{proc.get('PID')} / {proc.get('PPID')}"),
                          ("Start time", clean_time(proc.get("CreateTime"))),
                          ("Command line", CMD_BY_PID.get(int(pid)) or "Not available")])
        else:
            ui.note(f"PID {int(pid)} was not found in pslist.", "warn")
    else:
        ui.note("This service has no associated process (it was not running in the captured memory).")
    raw_viewer("View raw windows_svcscan.txt", SVC_FILE)


def page_dll():
    ui.page_header("DLL Analysis", "Modules loaded by a process, from windows.dlllist")
    files = dl.pid_files("windows_dlllist")
    if not files:
        ui.note("No windows_dlllist_<PID>.txt file was found in output/raw.", "warn")
        return
    pid = st.selectbox("Process (PID)", list(files))
    path = files[pid]
    proc = next((p for p in PSLIST if p.get("PID") == pid), None)
    if proc:
        st.caption(f"PID {pid} is {proc.get('ImageFileName')}")
    df = dl.parse_dlls(str(path), dl._mtime(path))
    if df.empty:
        ui.note(f"{path.name} could not be parsed as a table. The raw output is shown below instead.", "warn")
        raw_viewer(f"View raw {path.name}", path)
        return
    defender = {"mpsvc.dll", "mpclient.dll", "mprtp.dll", "mpengine.dll"}
    df.insert(0, "Note", df["DLL Name"].str.lower().map(lambda n: "Windows Defender component name" if n in defender else ""))
    ui.kpi_row([("Modules", len(df), f"Loaded in PID {pid}", None),
                ("Defender-named modules", int((df["Note"] != "").sum()), "Name match only", C["accent"])])
    hit = df[df["Note"] != ""]
    if not hit.empty:
        st.markdown("**Modules matching Windows Defender component names**")
        show_df(hit)
        ui.note("These modules match known Windows Defender component names. A name match alone does not prove authenticity; "
                "check the full path and the file signature.")
    q = st.text_input("Search DLL name or path")
    if q:
        df = df[df[["DLL Name", "DLL Path"]].apply(lambda c: c.str.contains(q, case=False, na=False)).any(axis=1)]
    row_cols = row_style(df, "Note", {"Windows Defender component name": C["accent"]})
    show_df(df, row_cols, height=480)
    raw_viewer(f"View raw {path.name}", path)


def page_findings():
    ui.page_header("Indicators & Findings", "Output of the automated analysis (fc.analyze)")
    ui.note(DISCLAIMER, "warn")
    if not FINDINGS:
        ui.note("The automated rules did not flag any indicators.", "good")
        return
    df = pd.DataFrame(FINDINGS).rename(columns={"Detail": "Details", "CmdLine": "Command Line"})
    df["PID"] = to_int(df["PID"])
    c1, c2, c3 = st.columns(3)
    sev = c1.multiselect("Severity", ["High", "Medium", "Low"], default=["High", "Medium", "Low"])
    cat = c2.multiselect("Category", sorted(df["Category"].unique()))
    q = c3.text_input("Search by PID or process")
    view = df[df["Severity"].isin(sev)]
    if cat:
        view = view[view["Category"].isin(cat)]
    if q:
        view = view[view["PID"].astype(str).str.contains(q, na=False) | view["Process"].astype(str).str.contains(q, case=False, na=False)]
    st.caption(f"{len(view)} of {len(df)} indicator(s).")
    show_df(view[["Severity", "Category", "PID", "Process", "Details"]], sev_style(view[["Severity", "Category", "PID", "Process", "Details"]]), height=420)
    st.markdown("**Indicator details**")
    for _, r in view.head(150).iterrows():
        with st.expander(f"{r['Severity']} · {r['Category']} · {r['Process']} (PID {r['PID']})"):
            ui.info_card([("Severity", r["Severity"]), ("Category", r["Category"]), ("Process", r["Process"]),
                          ("PID", r["PID"]), ("Details", r["Details"]), ("Command line", r["Command Line"] or "Not available")])
            ui.note(DISCLAIMER, "warn")
    if len(view) > 150:
        st.caption("Details are shown for the first 150 indicators. Use the filters to narrow the list.")


CUSTODY_NAMES = {"Evidence_ID": "Evidence ID", "Description": "Description", "Source_System": "Source System",
                 "Handled_By": "Handled By", "Acquired_By": "Acquired By", "Action": "Action",
                 "Date_Time": "Date and Time", "Acquisition_Date_Time": "Acquisition Date and Time",
                 "Tool_Used": "Tool Used", "File_Name": "File Name", "File_Size_Bytes": "File Size (bytes)",
                 "SHA256_Hash": "SHA-256 Hash", "Storage_Location": "Storage Location", "Notes": "Notes"}


def page_custody():
    ui.page_header("Chain of Custody", "Recorded handling history of the evidence")
    if CUSTODY is None:
        ui.note(CUSTODY_ERR, "warn")
        return
    ui.note(f"Evidence verification status: {HASH_STATUS}", HASH_KIND)
    if CUSTODY.empty:
        ui.note("The custody CSV has a header but no entries. No custody records have been added yet.", "warn")
        return
    show_df(CUSTODY.rename(columns=CUSTODY_NAMES), height=360)
    st.markdown("**Hash comparison**")
    st.caption(f"Hash stored at analysis time (output/meta.json): {HASH_CUR or 'not available'}")
    if HASH_RESULTS:
        show_df(pd.DataFrame(HASH_RESULTS))
    else:
        ui.note("No recorded hash could be compared with the current evidence hash.", "warn")
    st.markdown("**Handling history**")
    tcol = dl.find_col(CUSTODY, ["Date_Time", "Acquisition_Date_Time"])
    acol, wcol = dl.find_col(CUSTODY, ["Action"]), dl.find_col(CUSTODY, ["Handled_By", "Acquired_By"])
    ecol, ncol = dl.find_col(CUSTODY, ["Evidence_ID"]), dl.find_col(CUSTODY, ["Notes"])
    hist = CUSTODY.sort_values(tcol) if tcol else CUSTODY
    for _, r in hist.iterrows():
        st.markdown(f"- **{r[tcol] if tcol and r[tcol] else 'time not recorded'}** · {r[ecol] if ecol else ''} · "
                    f"{r[acol] if acol and r[acol] else 'action not recorded'} · by {r[wcol] if wcol and r[wcol] else 'not recorded'}"
                    + (f" · {r[ncol]}" if ncol and r[ncol] else ""))
    st.download_button("Download custody CSV", CUSTODY.to_csv(index=False), "chain_of_custody.csv")


def page_report():
    ui.page_header("Final Report", "Generated forensic report and downloadable results")
    report = dl.load_report()
    if report is None:
        ui.note("output/report.md was not found. Run scripts/analyze.py to generate it.", "warn")
        report = ""
    os_name, build = os_summary()
    appendix = ("\n\n## Appendix: System information (added by the dashboard from windows.info)\n"
                f"- Operating system (derived): {os_name}\n- Build: {build or 'not reported'}\n"
                f"- Kernel base: {INFO.get('Kernel Base', 'not reported')}\n- DTB: {INFO.get('DTB', 'not reported')}\n"
                f"- System root: {INFO.get('NtSystemRoot', 'not reported')}\n- System time: {clean_time(INFO.get('SystemTime'))}\n"
                if INFO else "")
    full = report + appendix if report else ""
    fdf = pd.DataFrame(FINDINGS)
    results = {"evidence": META, "hash_verification": {"status": HASH_STATUS, "comparisons": HASH_RESULTS},
               "summary": SUMMARY, "system_info": {k: str(v) for k, v in INFO.items()},
               "source_status": STATUS.to_dict("records"), "findings": FINDINGS, "disclaimer": DISCLAIMER}
    c1, c2, c3 = st.columns(3)
    c1.download_button("Download Markdown report", full or "No report available", "report.md", disabled=not full)
    c2.download_button("Download CSV findings", fdf.to_csv(index=False) if not fdf.empty else "", "findings.csv", disabled=fdf.empty)
    c3.download_button("Download JSON analysis results", json.dumps(results, indent=2, default=str), "analysis_results.json")
    if full:
        st.markdown('<div class="card">', unsafe_allow_html=True)
        st.markdown(full)
        st.markdown("</div>", unsafe_allow_html=True)


{"Overview": page_overview, "Evidence Information": page_evidence, "System Information": page_system,
 "Process Analysis": page_process, "Process Tree": page_tree, "Network Analysis": page_network,
 "Memory Injection Analysis": page_malfind, "Windows Services": page_services, "DLL Analysis": page_dll,
 "Indicators & Findings": page_findings, "Chain of Custody": page_custody, "Final Report": page_report}[page]()
