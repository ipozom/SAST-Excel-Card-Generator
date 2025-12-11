# SAST Excel Card Generator — Documentation

Summary
-------
This workspace contains a small pipeline that extracts SAST results from a Checkmarx Cx One JSON scan, prioritizes the findings and generates a formatted Excel sheet with a card-like layout for High severity SAST findings.

Key outputs (root)
- `sast_findings_summary.json` / `sast_findings_summary.csv` — all SAST findings extracted (404 entries in this run)
- `sast_findings_priority.json` / `sast_findings_priority.csv` — prioritized list (sorted by severity)
- `sast_top_vulnerable_files.csv` — top vulnerable source files
- `sast_high_vulnerabilities.xlsx` — final report with Excel "cards" for High findings (note: some runs use `sast_high_vulnerabilities.tmp.xlsx` if the main file is locked while open)

Why this exists
----------------
The goal is to provide triage-ready exports for security teams and a nicely-formatted Excel layout (screenshot-style) for High severity SAST findings so non-technical reviewers can see the vulnerability summary quickly.

Scripts (location: `scripts/`)
- `extract_sast_findings.py` — parse Checkmarx JSON (`Cx_ScanReport_*.json`) and write `sast_findings_summary.*` (JSON + CSV). Includes file, line, snippet, node and result viewer link.
- `prioritize_sast_findings.py` — load the summary and produce prioritized exports (`sast_findings_priority.*`, `sast_top_vulnerable_files.csv`).
- `generate_sast_high_xlsx.py` — generate the formatted Excel cards (A..E layout) for High severity findings only.
- `run_generate_temp.py` — helper runner that invokes the generator and saves to `sast_high_vulnerabilities.tmp.xlsx` (useful if the main XLSX is locked by Excel)
- `inspect_sast_xlsx.py` / `inspect_sast_xlsx_tmp.py` — tiny inspection helpers to programmatically verify merged ranges, header values, and alignment (helpful for automated checks).

Localization files
------------------
To support multiple languages (one Excel tab per idiom/language), the generator reads JSON files placed under `scripts/locales/`.

The generator will create one sheet/tab per locale and per severity (e.g. "High (EN)", "Medium (EN)", "Low (EN)", "High (ES)", ...). For each severity sheet the generator will include one example card per unique vulnerability type found for that severity (i.e., pick one representative finding for each vulnerability type).


What I implemented and fixed (high-level)
- Created extractor & prioritizer to produce JSON/CSV outputs from the Checkmarx JSON scan.
- Implemented `generate_sast_high_xlsx.py` to produce screenshot-style vulnerability cards (Title, Detalles técnicos, Archivo origen/dest, Descripción, Impacto, Recomendaciones, CWE).
- Fixed several formatting and merge problems with openpyxl:
  - Avoid writing directly into merged child cells (write only to top-left cell of merged ranges).
  - Ensure merges do not overlap and are created in correct order.
  - Shifted details columns left to remove the empty column (now uses A..E instead of A..F).
  - Stacked `Archivo destino` under `Archivo origen` rather than side-by-side.
  - Merged left-side headers vertically to match the right-side content blocks (Descripción, Impacto, Recomendaciones).
  - Center-aligned header cells in column A (title and section headers) and header cells in column B (Archivo origen / destino).
  - Added run helpers and inspection scripts to make verification repeatable.

Verification & current stats (from the workspace)
- Total SAST entries: 404 (1 High, 403 Medium)
- High findings exported to Excel — sample output saved to `sast_high_vulnerabilities.xlsx` and temporary file `sast_high_vulnerabilities.tmp.xlsx` (used when the main file cannot be overwritten)

How to regenerate everything
--------------------------------
Open PowerShell and run (from the workspace root):

```powershell
# 1) Extract SAST findings from the report
python .\scripts\extract_sast_findings.py

# 2) Prioritize and generate helper CSVs
python .\scripts\prioritize_sast_findings.py

# 3) Generate the XLSX for High severity findings
# If Excel has the target file open, use the temp runner instead
python .\scripts\generate_sast_high_xlsx.py
# or (safer) when report might be open
python .\scripts\run_generate_temp.py

# 4) Inspect the sheet programmatically
python .\scripts\inspect_sast_xlsx.py
# or for the temp file
python .\scripts\inspect_sast_xlsx_tmp.py
```

Notes / Gotchas
- openpyxl will raise a PermissionError if the target XLSX is open in Excel. Use `run_generate_temp.py` to avoid this or close Excel and re-run.
- The scripts assume the Checkmarx JSON file(s) are present in the repo root and that the summary products exist for the generator to pick up `sast_findings_priority.json`.

Next improvements (suggestions)
- Styling: tweak border thickness, header background colors, fonts and spacing to match the screenshot even more closely (I can apply this next).
- Extend `generate_sast_high_xlsx.py` to handle Medium/Critical too and optionally produce a single-page printable layout or per-finding files (PDF).
- Add a small test harness or CI job to auto-generate and confirm workbook merges/alignments on each change.

If you want I can now:
- polish styling to exactly match the screenshot (colors, sizes, borders), or
- add Medium/Critical generator & batch export, or
- produce a PDF/printable single-sheet layout.

---
Generated by the automation edits and verification steps in the repository on Dec 01, 2025.
