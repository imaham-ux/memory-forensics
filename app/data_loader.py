"""
Data access layer for the Memory Forensics dashboard.
Reads ONLY real analysis output. There is no demo data and no fallback data.
Paths follow the existing project structure and can be overridden with the
environment variables MF_OUTPUT_DIR and MF_EVIDENCE_DIR.
"""
import hashlib
import io
import json
import os
import re
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import forensics_core as fc  # noqa: E402  (existing backend, unchanged)

OUTPUT_DIR = Path(os.environ.get("MF_OUTPUT_DIR", ROOT / "output"))
RAW_DIR = OUTPUT_DIR / "raw"
EVIDENCE_DIR = Path(os.environ.get("MF_EVIDENCE_DIR", ROOT / "evidence"))
CUSTODY_CSV = ROOT / "docs" / "chain_of_custody.csv"
META_PATH = OUTPUT_DIR / "meta.json"
REPORT_PATH = OUTPUT_DIR / "report.md"
HEX64 = re.compile(r"\b[0-9a-fA-F]{64}\b")


# ---------------------------------------------------------------- file reading
def read_text_auto(path):
    """Read text and handle UTF-8, UTF-8 BOM and UTF-16 (PowerShell '>' redirection)."""
    b = Path(path).read_bytes()
    if b.startswith((b"\xff\xfe", b"\xfe\xff")):
        return b.decode("utf-16", errors="replace")
    if b.startswith(b"\xef\xbb\xbf"):
        return b.decode("utf-8-sig", errors="replace")
    if b"\x00" in b[:400]:
        return b.decode("utf-16-le", errors="replace")
    return b.decode("utf-8", errors="replace")


def _mtime(path):
    p = Path(path)
    return p.stat().st_mtime if p.exists() else 0


def json_files():
    return {p: RAW_DIR / f"{p}.json" for p in fc.PLUGINS}


def source_status():
    """One row per expected structured source: missing / invalid / empty / ok."""
    rows = []
    for plugin, path in json_files().items():
        status, n = "missing", 0
        if path.exists():
            try:
                obj = json.loads(read_text_auto(path))
                n = len(obj) if isinstance(obj, (list, dict)) else 0
                status = "ok" if n else "empty"
            except Exception:
                status = "invalid JSON"
        rows.append({"Source": f"output/raw/{plugin}.json", "Plugin": plugin,
                     "Status": status, "Records": n})
    return pd.DataFrame(rows)


@st.cache_data(show_spinner=False)
def _load_json(path, mtime):
    try:
        obj = json.loads(read_text_auto(path))
    except Exception:
        return []
    return obj if isinstance(obj, list) else []


def load_plugin_data():
    """Same structure as fc.load_raw_dir(): {plugin: [records]} (missing -> [])."""
    return {p: _load_json(str(path), _mtime(path)) if path.exists() else []
            for p, path in json_files().items()}


def last_analysis_time():
    times = [_mtime(p) for p in json_files().values() if p.exists()]
    return max(times) if times else 0


def load_meta():
    if META_PATH.exists():
        try:
            return json.loads(read_text_auto(META_PATH))
        except Exception:
            return {}
    return {}


def load_report():
    return read_text_auto(REPORT_PATH) if REPORT_PATH.exists() else None


# ---------------------------------------------------------------- text tables
_SKIP = ("Volatility 3 Framework", "Progress:", "WARNING", "INFO", "DEBUG")


def parse_vol_table(text, expect):
    """Parse Volatility 3 text output (tab separated, or column aligned)."""
    lines = [ln.rstrip("\r\n") for ln in text.splitlines()
             if ln.strip() and not ln.startswith(_SKIP) and set(ln.strip()) - set("-=+| ")]
    idx = next((i for i, ln in enumerate(lines)
                if all(e.lower() in ln.lower() for e in expect)), None)
    if idx is None:
        return pd.DataFrame()
    split = ((lambda s: s.split("\t")) if "\t" in lines[idx]
             else (lambda s: re.split(r"\s{2,}", s.strip())))
    header = [h.strip() for h in split(lines[idx])]
    rows = []
    for ln in lines[idx + 1:]:
        parts = [x.strip() for x in split(ln)]
        if len(parts) < len(header):
            parts += [""] * (len(header) - len(parts))
        elif len(parts) > len(header):
            parts = parts[:len(header) - 1] + [" ".join(parts[len(header) - 1:])]
        rows.append(parts)
    return pd.DataFrame(rows, columns=header)


def _key(s):
    return re.sub(r"[^a-z0-9]", "", str(s).lower())


def find_col(df, candidates):
    lookup = {_key(c): c for c in df.columns}
    for cand in candidates:
        if _key(cand) in lookup:
            return lookup[_key(cand)]
    return None


def standardize(df, mapping):
    """mapping: output column -> list of candidate source columns (first non-empty wins)."""
    out = pd.DataFrame(index=df.index)
    for new, cands in mapping.items():
        series = pd.Series([""] * len(df), index=df.index)
        for c in cands:
            src = find_col(df, [c])
            if src is not None:
                series = series.where(series.astype(str).str.strip() != "", df[src])
        out[new] = series
    return out


@st.cache_data(show_spinner=False)
def parse_services(path, mtime):
    df = parse_vol_table(read_text_auto(path), ["name", "start"])
    if df.empty:
        return df
    return standardize(df, {
        "Service Name": ["Name"], "Display Name": ["Display"], "PID": ["PID"],
        "Service Type": ["Type"], "Start Type": ["Start"], "State": ["State"],
        "Binary Path": ["Binary", "Binary (Registry)"], "Service DLL": ["Dll"]})


@st.cache_data(show_spinner=False)
def parse_dlls(path, mtime):
    df = parse_vol_table(read_text_auto(path), ["base", "size"])
    if df.empty:
        return df
    return standardize(df, {
        "DLL Name": ["Name"], "DLL Path": ["Path"], "Base Address": ["Base"],
        "DLL Size": ["Size"], "Load Count": ["LoadCount"], "Timestamp": ["LoadTime"]})


def pid_files(prefix):
    """{pid: path} for files such as windows_dlllist_948.txt."""
    found = {}
    for p in sorted(RAW_DIR.glob(f"{prefix}_*.txt")):
        m = re.search(r"_(\d+)\.txt$", p.name)
        if m:
            found[int(m.group(1))] = p
    return found


# ---------------------------------------------------------------- integrity
def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_sha_file(image_name):
    p = EVIDENCE_DIR / f"{image_name}.sha256"
    if not p.exists():
        return None
    m = HEX64.search(read_text_auto(p))
    return m.group(0).lower() if m else None


def load_custody():
    """Returns (DataFrame or None, error message or None). Never invents rows."""
    if not CUSTODY_CSV.exists():
        return None, "docs/chain_of_custody.csv was not found."
    try:
        df = pd.read_csv(io.StringIO(read_text_auto(CUSTODY_CSV)), dtype=str,
                         keep_default_na=False)
    except Exception as exc:
        return None, f"The custody CSV could not be read: {exc}"
    return df, None


def verify_hash(meta, custody):
    """Compare the hash computed at analysis time with every recorded value."""
    current = str(meta.get("sha256", "")).strip().lower()
    name = meta.get("image_name", "")
    records = []
    sha_file = read_sha_file(name) if name else None
    if sha_file:
        records.append((f"evidence/{name}.sha256", sha_file))
    if custody is not None and not custody.empty:
        hcol = find_col(custody, ["SHA256_Hash", "SHA256", "Hash"])
        fcol = find_col(custody, ["File_Name", "File Name"])
        acol = find_col(custody, ["Action"])
        if hcol:
            for i, row in custody.iterrows():
                val = HEX64.search(str(row[hcol]))
                if not val:
                    continue
                if fcol and name and str(row[fcol]).strip() != name:
                    continue
                act = f" - {row[acol]}" if acol and row[acol] else ""
                records.append((f"Custody CSV row {i + 1}{act}", val.group(0).lower()))
    results = [{"Recorded in": s, "Recorded SHA-256": v, "Result": "Match" if v == current else "MISMATCH"}
               for s, v in records]
    if not HEX64.fullmatch(current):
        status, kind = "No valid SHA-256 is stored in output/meta.json", "warn"
    elif not results:
        status, kind = "No independent record available to compare against", "warn"
    elif all(r["Result"] == "Match" for r in results):
        status, kind = f"Consistent with {len(results)} recorded value(s)", "good"
    else:
        status, kind = "MISMATCH with at least one recorded value", "bad"
    return current, results, status, kind
