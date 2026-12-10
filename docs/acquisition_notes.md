# Memory Acquisition Notes (apni VM ke liye)

> Sirf apni VM ya authorized system ki memory capture karo.

## Setup
- Host: (apna laptop OS)
- VM: Windows 10 evaluation (VirtualBox), 4 GB RAM
- Tool: WinPmem (GitHub: Velocidex/WinPmem releases)

## Steps (har step ka screenshot `screenshots/` mein rakho)
1. VM boot karo, login karo, kuch normal apps kholo (notepad, browser).
2. (Optional, safe test) VM ke andar `ping 8.8.8.8 -t` ya browser se koi site kholo taaki network artifacts bane.
3. Administrator Command Prompt kholo.
4. Capture: `winpmem_mini_x64_rc2.exe memdump.raw` (exact exe naam release ke hisaab se badal sakta hai).
5. File ko VM se host par copy karo (shared folder ya USB).
6. Host par: `python scripts/custody.py add evidence/memdump.raw --id EV-001 --by "Naam" --action Acquired --tool WinPmem --source "Lab-VM-01" --desc "RAM dump of Windows 10 VM"`
7. Original file read-only karo (Windows: Properties > Read-only). Analysis ke liye copy use karo.
8. Analysis se pehle: `python scripts/custody.py verify evidence/memdump.raw --id EV-001 --by "Naam"`

## Alternative (VirtualBox snapshot)
VM pause/save-state karke `.sav` / VBoxManage `debugvm dumpvmcore` se core dump bhi liya ja sakta hai
(`VBoxManage debugvm "VMNAME" dumpvmcore --filename=vm.elf`). Ye ELF format hota hai; Volatility 3 ke saath
compatibility check karo, warna WinPmem wala raw dump use karo.

## Observations to note
- Capture time, file size (RAM size ke aas-paas), hash, koi error.
- Acquisition tool khud memory mein footprint chhodta hai (limitation).
