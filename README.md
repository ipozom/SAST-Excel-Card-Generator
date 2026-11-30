# SAST Excel Card Generator

Pipeline that turns a Checkmarx One **json-v2 Scan Report** into triage-ready tables and a formatted Excel workbook. A Scan Report is the JSON file from **Scan History → Customize Report** (`Cx_ScanReport_*.json`): SAST queries are under `scanResults.resultsList`.

A **Project Report** (`reportType` contains `Project Report`, or `projectsOverview` without `scanResults`) is only a project summary. It has no individual findings, lines, nodes, or result links. The extractor will not turn one into `sast_findings_summary.*`.

Each severity/language sheet contains one card per vulnerability type, with the active occurrence count and a clickable result link when the report includes one.

## Outputs (project root)

| File | Contents |
| --- | --- |
| `sast_findings_summary.json` / `.csv` | Every SAST finding from the scan report |
| `sast_findings_priority.json` / `.csv` | Same findings, ordered Critical > High > Medium > Low > Info |
| `sast_top_vulnerable_files.csv` | Files with the most findings, split by severity (includes Info) |
| `sast_high_vulnerabilities.xlsx` | Cards for Critical, High, Medium, and Low (English and Spanish sheets) |
| `sast_low_vulnerabilities.xlsx` | Low cards only, built by the same generator |

If Excel has the target file open, the generator writes `<stem>.tmp.xlsx` instead (for example `sast_high_vulnerabilities.tmp.xlsx`).

## Scripts (`scripts/`)

- `extract_sast_findings.py` — read a json-v2 Scan Report and write the summary JSON and CSV. Severity, state, and status are stripped and normalized (`HIGH` → `High`, `NOT_EXPLOITABLE` → `Not Exploitable`, `RESOLVED` → `Resolved`). When `--report` / `-r` is omitted, the newest Scan Report in the project root is used (modification time, then filename). Project Reports in that folder are skipped when a Scan Report is present. Passing a Project Report explicitly prints the project name and last scan id (when the file has them) and exits with code 1 without changing `sast_findings_summary.*`.
- `prioritize_sast_findings.py` — sort the summary and write the priority files plus the top-files CSV. Rank is **Critical > High > Medium > Low > Info**.
- `generate_sast_high_xlsx.py` — build the card workbook. This is the only place card layout is implemented.
- `generate_sast_low_xlsx.py` — thin wrapper that calls `generate(severities=['Low'], ...)`.
- `run_generate_temp.py` — write the full workbook directly to `sast_high_vulnerabilities.tmp.xlsx`.
- `inspect_sast_xlsx.py`, `inspect_sast_xlsx_tmp.py`, `check_localized_sheets.py`, `debug_show_all_rows.py`, `inspect_low_xlsx.py` — check merges, alignment, sheet names, labels, and links. Paths are resolved from the script location, so the current working directory does not matter.

Locale text lives in `scripts/locales/<lang>.json`, keyed by `vulnerabilityType`.

## Generator CLI

```text
python .\scripts\generate_sast_high_xlsx.py [options]

--severities   Comma-separated list. Default: Critical,High,Medium,Low
               Info is supported when you add it (for example Critical,High,Info).
--langs        Comma-separated locale codes. Default: en,es
--out          Output .xlsx path. Default: sast_high_vulnerabilities.xlsx
--include-inactive
               Keep findings that are otherwise dropped (see triage below).
```

### Triage filter

By default, cards and occurrence counts ignore findings whose state is **Not Exploitable** or whose status is **Resolved**. The json-v2 status **Fixed** is treated the same way, because that enum is the resolved result in current Checkmarx One reports. `--include-inactive` keeps those findings in both the count and the representative card.

### Cards

- Sheet names look like `Critical (EN)` and `High (ES)` and stay within Excel's 31-character limit.
- Critical titles use a soft red fill (`#F4CCCC`). Other severities keep the neutral gray title.
- The title includes the active count, for example `Vulnerability High — SQL Injection (14 occurrences)` or `(14 ocurrencias)`.
- Technical details use the language of the sheet:

  | English | Spanish |
  | --- | --- |
  | Line: | Línea: |
  | Affected element: | Elemento afectado: |
  | Destination element: | Elemento destino: |
  | Occurrences in scan: | Ocurrencias en el escaneo: |
  | Checkmarx link: | Enlace Checkmarx: |

- When `resultViewerLink` is present, the Checkmarx link row is an Excel hyperlink.
- If a vulnerability type has no entry in the locale file, the card uses a neutral SAST description that names the `vulnerabilityType`, the CWE id, and `queryDescriptionLink`. The generator prints a warning listing those keys. It does not reuse the cleartext-PII write-up for unrelated queries.

Values are written to the top-left cell of each merged range before the merge, so openpyxl does not hit `MergedCell` write errors.

## How to regenerate

From the project root in PowerShell, with the scan report in that folder:

```powershell
# Newest Scan Report (scanResults) is selected. Project Reports are skipped.
python .\scripts\extract_sast_findings.py
# Or pick a file explicitly:
# python .\scripts\extract_sast_findings.py --report .\Cx_ScanReport_2025-12-01_215932.json

python .\scripts\prioritize_sast_findings.py

python .\scripts\generate_sast_high_xlsx.py
# Examples:
# python .\scripts\generate_sast_high_xlsx.py --severities Critical,High --langs en
# python .\scripts\generate_sast_high_xlsx.py --include-inactive --out .\sast_review.xlsx

python .\scripts\generate_sast_low_xlsx.py

python .\scripts\inspect_sast_xlsx.py
python .\scripts\check_localized_sheets.py
```

## Notes

- Export a **Scan Report (JSON)** from Scan History → Customize Report, with Critical, High, Medium, and Low included. A Project Report cannot be used in its place.
- Close the workbook in Excel before regenerating, or let the script fall back to `<stem>.tmp.xlsx`.
- The summary and priority files have to exist before the Excel step. The priority export also carries `cweId` and `queryDescriptionLink` so unlocalized cards can cite them.
- Helper scripts resolve the project root with `Path(__file__).resolve().parents[1]`, so they work from any working directory.
