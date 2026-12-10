#!/usr/bin/env python3
"""
Memory image par Volatility 3 plugins chalata hai, JSON save karta hai,
findings nikalta hai aur output/report.md banata hai.

Usage:
  python scripts/analyze.py evidence/MemoryDump_Lab1.raw --source "MemLabs Lab 1 (public sample)"
"""
import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import forensics_core as fc  # noqa: E402


def vol_command():
    exe = shutil.which("vol") or shutil.which("vol.py")
    if exe:
        return [exe]
    return [sys.executable, "-m", "volatility3"]


def run_plugin(image, plugin, raw_dir):
    print(f"[*] Running {plugin} ...")
    cmd = vol_command() + ["-q", "-r", "json", "-f", str(image), plugin]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
    except FileNotFoundError:
        sys.exit("[!] Volatility 3 nahi mila. venv activate karo aur 'pip install volatility3' chalao.")
    (raw_dir / f"{plugin}.json").write_text(res.stdout, encoding="utf-8")
    if res.returncode != 0:
        print(f"    [!] {plugin} fail: {res.stderr.strip()[-300:]}")
        return
    print(f"    [+] saved output/raw/{plugin}.json")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("--out", default="output")
    ap.add_argument("--source", default="Public sample / authorized lab image")
    args = ap.parse_args()

    image = Path(args.image)
    if not image.exists():
        sys.exit(f"[!] File nahi mili: {image}")
    out = Path(args.out)
    raw_dir = out / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    print("[*] SHA-256 nikal rahe hain...")
    digest = fc.sha256_of(image)
    Path(str(image) + ".sha256").write_text(f"{digest}  {image.name}\n")
    print(f"[+] SHA-256: {digest}")

    meta = {"image_name": image.name, "image_size": image.stat().st_size,
            "sha256": digest, "source": args.source}
    (out / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    for plugin in fc.PLUGINS:
        run_plugin(image, plugin, raw_dir)

    data = fc.load_raw_dir(raw_dir)
    findings, summary = fc.analyze(data)
    report = fc.build_report_md(meta, data, findings, summary)
    (out / "report.md").write_text(report, encoding="utf-8")
    print(f"\n[+] Report: {out / 'report.md'}")
    print(f"[+] Indicators: {summary['findings_total']} "
          f"(High {summary['high']}, Medium {summary['medium']}, Low {summary['low']})")
    print("[+] Dashboard: streamlit run app/dashboard.py")


if __name__ == "__main__":
    main()
