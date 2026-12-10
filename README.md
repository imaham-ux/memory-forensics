# Memory Forensics for Investigating Cyberattacks

Reproducible case study: memory acquisition, chain of custody, Volatility 3 analysis,
automated indicator extraction aur Streamlit dashboard.

## Folder structure
```
memory-forensics-project/
├── app/dashboard.py            Streamlit dashboard
├── scripts/
│   ├── analyze.py              Volatility plugins chalata hai + report banata hai
│   ├── forensics_core.py       Detection rules + report builder
│   ├── custody.py              Chain of custody CSV helper (hash auto)
│   └── make_demo_data.py       Synthetic demo data (testing only)
├── demo_data/                  Synthetic JSON (NOT real case)
├── evidence/                   Memory image yahan rakho (zip mein nahi hai)
├── output/                     analyze.py ka output (raw JSON, meta.json, report.md)
├── docs/                       custody CSV, acquisition notes, limitations, slide outline
├── screenshots/                Presentation screenshots
├── presentation/               Apni slides yahan rakho
├── GUIDE.md                    Step-by-step beginner guide (YAHAN SE SHURU KARO)
└── requirements.txt
```

## Quick start
```
python -m venv venv
venv\Scripts\activate            (Mac/Linux: source venv/bin/activate)
pip install -r requirements.txt
python scripts/make_demo_data.py
streamlit run app/dashboard.py   -> sidebar mein "Synthetic demo" chuno
```
Phir `GUIDE.md` follow karke real image analyze karo.

## Ethics
Sirf apni VM, public samples ya written authorization wale systems. Synthetic demo data ko real finding mat bolo.
