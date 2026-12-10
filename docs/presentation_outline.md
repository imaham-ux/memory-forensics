# Presentation Outline (19 slides)

| # | Heading | Content | Source/Proof |
|---|---|---|---|
| 1 | Title | Topic, naam, date | - |
| 2 | Introduction | Memory forensics kya hai; fileless malware, disk par kam traces | - |
| 3 | Why RAM? | Processes, network, injected code, keys sirf RAM mein | - |
| 4 | Forensic workflow | Identify, Preserve, Acquire, Analyze, Report | NIST SP 800-86 |
| 5 | Order of volatility | Registers/cache, RAM, network state, disk, logs | RFC 3227 |
| 6 | Acquisition methods | WinPmem, FTK Imager, DumpIt, LiME (Linux), VM snapshot | - |
| 7 | Demo 1: Acquisition | Apni VM ka capture, screenshots | screenshots/ |
| 8 | Chain of custody | Fields, SHA-256, read-only copy, verify | docs/chain_of_custody.csv |
| 9 | Tools & environment | Python, Volatility 3, symbols, project structure | README |
| 10 | Case study overview | Image source, OS, size, hash, authorization | output/meta.json |
| 11 | Methodology | info -> pslist/psscan -> pstree -> cmdline -> netscan -> malfind | flow diagram |
| 12 | Demo 2: Processes | pslist/pstree screenshots, suspicious process highlight | screenshots/ |
| 13 | Network artifacts | netscan, IPs, ports, owner PID | dashboard Network tab |
| 14 | Code injection | malfind explanation (RWX) | dashboard malfind tab |
| 15 | IOC table | Process, PID, IP, file, hash | dashboard Indicators tab |
| 16 | Automation + app | analyze.py + Streamlit dashboard screenshots/live demo | app/dashboard.py |
| 17 | Limitations | docs/limitations.md | - |
| 18 | Conclusion + future work | Summary, YARA, timeline, Linux memory | - |
| 19 | References | Volatility 3 docs, MemLabs, NIST SP 800-86, RFC 3227, ACPO guide | - |

## Tips
- Real findings sirf apni image ke output se likho. Synthetic demo data ko real mat bataana.
- Har claim ke saath PID/IP/screenshot rakho (reproducible).
- Live demo fail ho sakta hai, isliye backup screenshots/video rakho.
