# Limitations (slide + report ke liye)

1. **Indicators, not proof:** automated flags manual validation ke bina conclusion nahi hain.
2. **False positives:** malfind browsers/JIT/AV par bhi hit deta hai; psscan-only process normally exit hua ho sakta hai.
3. **Snapshot:** RAM sirf ek moment ka state hai; purani activity overwrite ho sakti hai.
4. **Acquisition footprint:** capture tool khud memory badalta hai (volatile data ka lock-free live capture perfect nahi).
5. **Symbols/OS support:** Volatility ko sahi symbols chahiye; purani/unsupported OS images mein plugins fail ho sakte hain.
6. **Anti-forensics:** rootkits, process hollowing, memory encryption detection ko chhupa sakte hain.
7. **Heuristic rules:** hamari rules list chhoti hai, advanced malware miss ho sakta hai.
8. **Single sample:** ek hi image ka case study poori threat landscape represent nahi karta.
9. **Legal/ethical:** sirf authorized ya public samples; real cases mein legal authority aur documented consent chahiye.
