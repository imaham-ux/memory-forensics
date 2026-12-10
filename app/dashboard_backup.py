"""
Streamlit dashboard.
Run: streamlit run app/dashboard.py
"""
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import forensics_core as fc  # noqa: E402

st.set_page_config(page_title="Memory Forensics Dashboard", page_icon="🧠", layout="wide")
st.title("🧠 Memory Forensics Case Study Dashboard")

# ---------- Sidebar: data source ----------
st.sidebar.header("Data source")
choice = st.sidebar.radio(
    "Kaunsa data dikhana hai?",
    ["Real analysis (output/)", "Synthetic demo (demo_data/)"])

if choice.startswith("Real"):
    raw_dir, meta_path = ROOT / "output" / "raw", ROOT / "output" / "meta.json"
else:
    raw_dir, meta_path = ROOT / "demo_data", ROOT / "demo_data" / "meta.json"

meta = fc.load_meta(meta_path)
data = fc.load_raw_dir(raw_dir)

if not any(data.values()):
    st.warning("Abhi koi analysis data nahi mila. Pehle `python scripts/analyze.py "
               "evidence/<image>.raw` chalao, ya sidebar se Synthetic demo chuno.")
    st.stop()

if choice.startswith("Synthetic"):
    st.error("⚠️ Ye SYNTHETIC demo data hai, real case nahi. Sirf dashboard test karne ke liye.")

findings, summary = fc.analyze(data)

# ---------- Tabs ----------
tabs = st.tabs(["Overview", "Processes", "Process tree", "Network",
                "Injection (malfind)", "Indicators", "Chain of custody", "Report"])

with tabs[0]:
    st.subheader("Evidence details")
    c1, c2 = st.columns(2)
    c1.write(f"**Image:** {meta.get('image_name', 'n/a')}")
    c1.write(f"**Size:** {meta.get('image_size', 0):,} bytes")
    c2.write(f"**Source/authorization:** {meta.get('source', 'n/a')}")
    st.code(f"SHA-256: {meta.get('sha256', 'n/a')}")
    m = st.columns(5)
    m[0].metric("pslist", summary["pslist_count"])
    m[1].metric("psscan", summary["psscan_count"])
    m[2].metric("Connections", summary["netscan_count"])
    m[3].metric("malfind hits", summary["malfind_count"])
    m[4].metric("Indicators", summary["findings_total"])
    st.subheader("Severity split")
    st.bar_chart(pd.DataFrame({"count": [summary["high"], summary["medium"], summary["low"]]},
                              index=["High", "Medium", "Low"]))
    info = data.get("windows.info", [])
    if info:
        with st.expander("windows.info (OS details)"):
            st.dataframe(pd.DataFrame(info), width="stretch")

with tabs[1]:
    st.subheader("Processes")
    which = st.radio("Plugin", ["pslist", "psscan"], horizontal=True)
    df = pd.DataFrame(data.get(f"windows.{which}", []))
    q = st.text_input("Filter (naam ya PID)")
    if q and not df.empty:
        mask = df.astype(str).apply(lambda col: col.str.contains(q, case=False)).any(axis=1)
        df = df[mask]
    st.dataframe(df, width="stretch")
    cmd = pd.DataFrame(data.get("windows.cmdline", []))
    if not cmd.empty:
        st.subheader("Command lines")
        st.dataframe(cmd, width="stretch")

with tabs[2]:
    st.subheader("Parent-child tree (pslist se)")
    st.code("\n".join(fc.build_tree_lines(data.get("windows.pslist", []))) or "No data")
    st.caption("Suspicious tree: cmd.exe -> unknown exe -> lsass.exe jaisi chains par shak karo.")

with tabs[3]:
    st.subheader("Network connections (netscan)")
    net = pd.DataFrame(data.get("windows.netscan", []))
    if net.empty:
        st.info("No netscan data.")
    else:
        only_ext = st.checkbox("Sirf external IPs dikhao")
        if only_ext:
            net = net[net["ForeignAddr"].apply(fc.is_external_ip)]
        st.dataframe(net, width="stretch")

with tabs[4]:
    st.subheader("malfind: possible injected memory")
    mf = pd.DataFrame(data.get("windows.malfind", []))
    cols = [c for c in ["PID", "Process", "Start VPN", "End VPN", "Protection"] if c in mf.columns]
    st.dataframe(mf[cols] if not mf.empty else mf, width="stretch")
    st.caption("Dhyan: browsers/JIT par false positives common hain. Manual verify zaroori hai.")

with tabs[5]:
    st.subheader("Automated indicators")
    if findings:
        fdf = pd.DataFrame(findings)
        sev = st.multiselect("Severity", ["High", "Medium", "Low"], default=["High", "Medium", "Low"])
        st.dataframe(fdf[fdf["Severity"].isin(sev)], width="stretch")
        st.caption("Ye indicators hain, proof nahi. Har item manually validate karke hi conclusion likho.")
    else:
        st.success("Koi indicator flag nahi hua.")

with tabs[6]:
    st.subheader("Chain of custody")
    csv_path = ROOT / "docs" / "chain_of_custody.csv"
    if csv_path.exists():
        cdf = pd.read_csv(csv_path, dtype=str).fillna("")
        st.dataframe(cdf, width="stretch")
        st.download_button("Download CSV", cdf.to_csv(index=False), "chain_of_custody.csv")
    else:
        st.info("docs/chain_of_custody.csv abhi nahi bana. `python scripts/custody.py add ...` chalao.")
    st.markdown("""**Rules:** pehle RAM capture -> turant SHA-256 -> original read-only rakho ->
analysis copy par karo -> har handling entry likho -> analysis se pehle hash dobara verify karo.""")

with tabs[7]:
    st.subheader("Markdown report")
    report = fc.build_report_md(meta, data, findings, summary)
    st.download_button("Download report.md", report, "report.md")
    st.markdown(report)
