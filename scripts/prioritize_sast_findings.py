import json
import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IN_JSON = ROOT / 'sast_findings_summary.json'
OUT_PRI_JSON = ROOT / 'sast_findings_priority.json'
OUT_PRI_CSV = ROOT / 'sast_findings_priority.csv'
OUT_TOPFILES_CSV = ROOT / 'sast_top_vulnerable_files.csv'

SEVERITY_ORDER = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Information': 4}

# Fields to include in the prioritized export
EXPORT_FIELDS = [
    'vulnerabilityType',
    'severity',
    'queryTotal',
    'sourceFile',
    'sourceLine',
    'destinationFile',
    'destinationLine',
    'sourceNode',
    'destinationNode',
    'resultViewerLink',
    'status',
    'state',
    'foundDate'
]


def load_findings(path):
    if not path.exists():
        raise FileNotFoundError(path)
    with path.open('r', encoding='utf-8') as fh:
        return json.load(fh)


def sort_findings(findings):
    # Default severity rank if not found
    def rank(f):
        return SEVERITY_ORDER.get(f.get('severity') or 'Medium', 2)
    # stable sort by severity then by queryTotal descending
    return sorted(findings, key=lambda f: (rank(f), -(f.get('queryTotal') or 0)))


def write_json(out_path, data):
    with out_path.open('w', encoding='utf-8') as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)


def write_csv(out_path, rows, fieldnames):
    with out_path.open('w', encoding='utf-8', newline='') as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for r in rows:
            # keep only requested fields (fill blank for missing)
            row = {k: (r.get(k, '') if r.get(k) is not None else '') for k in fieldnames}
            writer.writerow(row)


def top_files_summary(findings, top_n=25):
    # Count occurrences per source and destination file
    counts = {}
    for f in findings:
        sf = f.get('sourceFile') or ''
        df = f.get('destinationFile') or ''
        for file in (sf, df):
            if not file:
                continue
            if file not in counts:
                counts[file] = {'total': 0, 'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0}
            counts[file]['total'] += 1
            sev = f.get('severity') or 'Medium'
            if sev not in counts[file]:
                counts[file][sev] = 0
            counts[file][sev] += 1

    # Build rows sorted by total desc
    rows = []
    for file, stats in counts.items():
        rows.append({'file': file, 'total': stats['total'], 'Critical': stats.get('Critical',0), 'High': stats.get('High',0), 'Medium': stats.get('Medium',0), 'Low': stats.get('Low',0)})
    rows = sorted(rows, key=lambda r: -r['total'])
    return rows[:top_n]


if __name__ == '__main__':
    findings = load_findings(IN_JSON)
    prioritized = sort_findings(findings)

    # Write a compact prioritized JSON (keeping only key fields)
    compact = [{k: item.get(k, '') for k in EXPORT_FIELDS} for item in prioritized]
    write_json(OUT_PRI_JSON, compact)

    # Write prioritized CSV
    write_csv(OUT_PRI_CSV, compact, EXPORT_FIELDS)

    # Write top files CSV
    top_rows = top_files_summary(findings, top_n=50)
    top_fields = ['file', 'total', 'Critical', 'High', 'Medium', 'Low']
    write_csv(OUT_TOPFILES_CSV, top_rows, top_fields)

    print('Wrote', OUT_PRI_JSON)
    print('Wrote', OUT_PRI_CSV)
    print('Wrote', OUT_TOPFILES_CSV)
