#!/usr/bin/env python3
"""
Chain of custody CSV mein entry add karta hai (hash automatically nikalta hai).

Examples:
  python scripts/custody.py add evidence/memdump.raw --id EV-001 --by "Aapka Naam" \
      --action "Acquired" --tool WinPmem --source "Lab-VM-01" --notes "Volatile data first"
  python scripts/custody.py verify evidence/memdump.raw --id EV-001 --by "Aapka Naam"
"""
import argparse
import csv
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import forensics_core as fc  # noqa: E402

CSV_PATH = Path("docs/chain_of_custody.csv")
FIELDS = ["Evidence_ID", "Description", "Source_System", "Handled_By", "Action",
          "Date_Time", "Tool_Used", "File_Name", "File_Size_Bytes", "SHA256_Hash",
          "Storage_Location", "Notes"]


def append(row):
    new = not CSV_PATH.exists()
    CSV_PATH.parent.mkdir(exist_ok=True)
    with open(CSV_PATH, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, lineterminator="\n")
        if new:
            w.writeheader()
        w.writerow(row)


def last_hash(evidence_id):
    if not CSV_PATH.exists():
        return None
    h = None
    with open(CSV_PATH, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["Evidence_ID"] == evidence_id and r["SHA256_Hash"]:
                h = r["SHA256_Hash"]
    return h


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add")
    a.add_argument("file")
    a.add_argument("--id", required=True)
    a.add_argument("--by", required=True)
    a.add_argument("--action", default="Acquired")
    a.add_argument("--tool", default="")
    a.add_argument("--source", default="")
    a.add_argument("--desc", default="")
    a.add_argument("--notes", default="")
    v = sub.add_parser("verify")
    v.add_argument("file")
    v.add_argument("--id", required=True)
    v.add_argument("--by", required=True)
    args = ap.parse_args()

    p = Path(args.file)
    if not p.exists():
        sys.exit(f"[!] File nahi mili: {p}")
    digest = fc.sha256_of(p)
    now = f"{datetime.now():%Y-%m-%d %H:%M:%S}"

    if args.cmd == "add":
        append({"Evidence_ID": args.id, "Description": args.desc, "Source_System": args.source,
                "Handled_By": args.by, "Action": args.action, "Date_Time": now,
                "Tool_Used": args.tool, "File_Name": p.name, "File_Size_Bytes": p.stat().st_size,
                "SHA256_Hash": digest, "Storage_Location": str(p.parent), "Notes": args.notes})
        print(f"[+] Entry added. SHA-256: {digest}")
    else:
        old = last_hash(args.id)
        ok = old == digest
        append({"Evidence_ID": args.id, "Description": "", "Source_System": "",
                "Handled_By": args.by, "Action": "Hash verification", "Date_Time": now,
                "Tool_Used": "scripts/custody.py", "File_Name": p.name,
                "File_Size_Bytes": p.stat().st_size, "SHA256_Hash": digest,
                "Storage_Location": str(p.parent),
                "Notes": "MATCH - integrity intact" if ok else "MISMATCH - evidence may be altered!"})
        print("[+] MATCH" if ok else f"[!] MISMATCH (recorded: {old})")


if __name__ == "__main__":
    main()
