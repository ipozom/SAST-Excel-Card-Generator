# Changelog

## 2026-11-30 — Checkmarx One json-v2 alignment

Extraction
- `extract_sast_findings.py` no longer hardcodes `Cx_ScanReport_2025-12-01_215932.json`. With no `--report` / `-r`, it selects the newest `Cx_ScanReport_*.json` in the project root and prints that path.
- Severity, state, and status are stripped and normalized (`CRITICAL` → `Critical`, `NOT_EXPLOITABLE` → `Not Exploitable`, `INFO` / `Information` → `Info`). The summary JSON and CSV keep the same fields. Source and destination fall back to `nodes` when the flat file/line fields are empty.

Prioritization
- Severity rank is explicit: **Critical > High > Medium > Low > Info**.
- The priority export adds `cweId` and `queryDescriptionLink`. The top-files CSV adds an Info column.

Excel cards (`generate_sast_high_xlsx.py`)
- Default sheets are Critical, High, Medium, and Low, in English and Spanish. Info is available through `--severities`.
- CLI: `--severities`, `--langs`, `--out`, and `--include-inactive`.
- Critical titles use fill `#F4CCCC`.
- Findings with state `Not Exploitable` or status `Resolved` (and json-v2 status `Fixed`) are left out of representative cards and occurrence counts unless `--include-inactive` is set.
- Technical labels follow the sheet language (English tabs no longer say `Línea:` or `Elemento afectado:`).
- Each card shows how many active findings share that severity and vulnerability type, in the title and in a technical-details row.
- `resultViewerLink` is written as a clickable hyperlink in the technical-details block.
- A vulnerability type missing from the locale file gets a neutral SAST write-up that cites the type, CWE id, and query link. The old cleartext-PII / TLS paragraph is no longer the fallback. Missing keys are printed as a warning.
- `wb.save` catches `PermissionError` and writes `<stem>.tmp.xlsx`.
- `generate_sast_low_xlsx.py` only calls `generate(severities=['Low'], ...)`.

Inspection scripts
- `inspect_sast_xlsx.py`, `inspect_sast_xlsx_tmp.py`, `check_localized_sheets.py`, `debug_show_all_rows.py`, and `list_unique_types.py` resolve workbooks and summaries from `Path(__file__).resolve().parents[1]`.

## 2025-12-01 — Initial generator

Files added
- `README.md` — this documentation.
- `sast_high_vulnerabilities.tmp.xlsx` — temporary generated output (when the main file is locked).
- `scripts/run_generate_temp.py` — runner helper that writes to the temporary XLSX.
- `scripts/inspect_sast_xlsx_tmp.py` — inspector for the temporary output.

Files modified
- `scripts/generate_sast_high_xlsx.py` — the main generator: many layout fixes and improvements were implemented including:
  - Changed layout to use columns A..E (removed blank column).
  - Stacked "Archivo destino" under "Archivo origen" instead of side-by-side.
  - Merged vertical left headers (Detalles técnicos, Descripción del riesgo, Impacto potencial, Recomendaciones) to span their right-side content blocks.
  - Corrected merged-cell ordering and writing (always write to top-left cell of merged ranges to avoid MergedCell write errors).
  - Center-aligned column A headers and column B origin/destination headers.
  - Added localization support: load per-language templates from `scripts/locales/<lang>.json` and generate one sheet per language (EN and ES by default).
  - Adjusted loops and column ranges to match the new layout.

- `scripts/inspect_sast_xlsx.py` & `scripts/inspect_sast_xlsx_tmp.py` — added/extended to print merged ranges, sample rows and alignments for quick verification.

Other files created/used (existing)
- `scripts/extract_sast_findings.py` — extraction pipeline (used to produce `sast_findings_summary.*`).
- `scripts/prioritize_sast_findings.py` — produce prioritized JSON/CSV and `sast_top_vulnerable_files.csv`.

Verification steps performed
- Programmatically verified SAST counts from the scan available in that session: 404 total (High: 1, Medium: 403).
- Generated Excel output and verified merged ranges and alignments programmatically using the inspect scripts.

Notes
- The main XLSX (`sast_high_vulnerabilities.xlsx`) may be locked by Excel; the generator now falls back to `<stem>.tmp.xlsx` on its own. `run_generate_temp.py` still writes the temporary path directly.
