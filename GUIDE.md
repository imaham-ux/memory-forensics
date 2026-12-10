# GUIDE: Zero se Final Presentation tak

## PART 0: Pehle samajh lo
Memory forensics = computer ki RAM ka snapshot lekar usme malware, suspicious processes,
network connections dhoondhna. Tumhara project 4 kaam karta hai:
1. Acquisition (RAM lena) + chain of custody (record + hash)
2. Authorized sample image analyze karna (Volatility 3)
3. Findings + limitations likhna
4. Dashboard (application) jo results dikhaye

## PART 1: Software install (Windows)
1. **Python 3.10+**: python.org se. Installer mein "Add Python to PATH" tick karo.
2. **VS Code**: code.visualstudio.com
3. **7-Zip**: 7-zip.org (sample extract karne ke liye)
4. **VirtualBox** (sirf acquisition demo ke liye): virtualbox.org
5. Disk space: kam se kam 20 GB free.

Check: terminal kholo aur `python --version`.

## PART 2: Project setup
1. ZIP ko extract karo, folder VS Code mein kholo (File > Open Folder).
2. Terminal: Terminal > New Terminal.
3. Commands:
```
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
vol -h
```
Agar PowerShell "running scripts is disabled" bole:
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` chalao, ya Command Prompt (cmd) use karo.

Agar `vol` nahi mile to `python -m volatility3 -h` try karo.

## PART 3: Dashboard pehle test karo (image ke bina)
```
python scripts/make_demo_data.py
streamlit run app/dashboard.py
```
Browser khulega. Sidebar mein **Synthetic demo** chuno. 8 tabs dikhenge. Ye nakli data hai,
sirf ye dekhne ke liye ki app chal raha hai. Isme ek fake `svch0st.exe` hai jo example indicators dikhata hai.

## PART 4: Real image lena (analysis ke liye)
1. Browser mein search karo: **MemLabs GitHub stuxnet999**. Repo kholo, Lab 1 ka download link README mein milega.
2. Download karke 7-Zip se extract karo.
3. File ko `evidence/` mein rakho (jaise `evidence/MemoryDump_Lab1.raw`).
4. Hash aur custody entry:
```
python scripts/custody.py add evidence/MemoryDump_Lab1.raw --id EV-002 --by "Aapka Naam" --action Downloaded --tool Browser --source "MemLabs Lab 1 (public CTF sample)" --desc "Public authorized sample"
```
Note: MemLabs images Windows 7 x64 hain. Volatility 3 ko pehli baar Microsoft se symbols download karne padte hain
(internet on rakho). Lab 1 ke plugins kabhi-kabhi symbol issue se fail ho sakte hain; error aaye to
`output/raw/` ki JSON file khali hogi aur terminal mein error dikhega. Tab error yahan paste karna.

## PART 5: Analysis chalao
```
python scripts/analyze.py evidence/MemoryDump_Lab1.raw --source "MemLabs Lab 1 (public CTF sample)"
```
Pehli baar 10 se 30 min lag sakte hain. Output:
- `output/raw/*.json` (har plugin ka raw result)
- `output/meta.json` (hash, size)
- `output/report.md` (auto report)

Dashboard par real data dekho:
```
streamlit run app/dashboard.py
```
Sidebar mein **Real analysis** chuno.

## PART 6: Manual commands (screenshots ke liye)
```
vol -f evidence/MemoryDump_Lab1.raw windows.info
vol -f evidence/MemoryDump_Lab1.raw windows.pslist
vol -f evidence/MemoryDump_Lab1.raw windows.pstree
vol -f evidence/MemoryDump_Lab1.raw windows.cmdline
vol -f evidence/MemoryDump_Lab1.raw windows.netscan
vol -f evidence/MemoryDump_Lab1.raw windows.malfind
```
Har command ka screenshot `screenshots/` mein rakho (01_info.png, 02_pslist.png ...).

## PART 7: Findings kaise padho
| Dikhe | Matlab |
|---|---|
| Naam jaise `svch0st.exe` | Lookalike, shak |
| `lsass.exe` 2 baar | Ek hi hona chahiye |
| `svchost.exe` ka parent `services.exe` nahi | Suspicious |
| `cmd.exe` se bana unknown exe | Context dekho |
| External IP + ESTABLISHED + ajeeb process | Possible C2 |
| malfind `PAGE_EXECUTE_READWRITE` | Injection ho sakta hai, false positive bhi |

Har indicator ke liye likho: kya mila, kahan (PID/IP), kyun suspicious, confidence, aur kya verify karna baaki hai.

## PART 8: Apni VM ki RAM capture (acquisition demo)
`docs/acquisition_notes.md` follow karo. Sirf apni VM. Har step ka screenshot lo.
Phir `custody.py add` aur `custody.py verify` chalao. Is image par bhi `analyze.py` chala sakte ho
(Windows 10 image par symbols alag download honge, time lagega).

## PART 9: Presentation
`docs/presentation_outline.md` mein 19 slides ka plan hai. Slides `presentation/` mein save karo.
Demo ke liye: dashboard live dikhao + backup screenshots rakho.

## PART 10: Submission checklist
- [ ] Image source + authorization likha
- [ ] SHA-256 report mein
- [ ] chain_of_custody.csv bhara hua
- [ ] Commands + screenshots reproducible
- [ ] Findings with PID/IP/evidence
- [ ] Limitations slide
- [ ] Synthetic data ko real nahi dikhaya
- [ ] References (Volatility 3 docs, NIST SP 800-86, RFC 3227, MemLabs)

## Common errors
| Error | Fix |
|---|---|
| `vol` not recognized | venv activate karo |
| Symbols error / plugin fail | Internet on, dobara chalao, Win7 image use karo |
| Streamlit command nahi mila | venv activate + `pip install -r requirements.txt` |
| Dashboard "no data" | analyze.py chalao ya Synthetic demo chuno |
