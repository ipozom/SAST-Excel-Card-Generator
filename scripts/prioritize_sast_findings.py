import csv
import json
from pathlib import Path

from extract_sast_findings import normalize_severity, normalize_state, normalize_status

ROOT = Path(__file__).resolve().parents[1]
IN_JSON = ROOT / 'sast_findings_summary.json'
OUT_PRI_JSON = ROOT / 'sast_findings_priority.json'
OUT_PRI_CSV = ROOT / 'sast_findings_priority.csv'
OUT_TOPFILES_CSV = ROOT / 'sast_top_vulnerable_files.csv'

# Critical > High > Medium > Low > Info.
# "Information" is a legacy alias; the extractor emits "Info".
SEVERITY_ORDER = {
    'Critical': 0,
    'High': 1,
    'Medium': 2,
    'Low': 3,
    'Info': 4,
    'Information': 4,
}

TRACKED_SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Info')

# Fields to include in the prioritized export.
# cweId and queryDescriptionLink are appended so the Excel cards can
# build a generic write-up when a vulnerability type has no locale entry.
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
    'foundDate',
    'cweId',
    'queryDescriptionLink',
    'similarityId',
    'serviceName',
    'nodeCount',
    'complianceStandards',
]


def load_findings(path):
    if not path.exists():
        raise FileNotFoundError(path)
    with path.open('r', encoding='utf-8') as fh:
        return json.load(fh)


def severity_rank(finding):
    name = normalize_severity(finding.get('severity'))
    if not name:
        return len(SEVERITY_ORDER)
    return SEVERITY_ORDER.get(name, len(SEVERITY_ORDER))


def sort_findings(findings):
    # Stable sort by severity (Critical first), then by queryTotal descending.
    return sorted(findings, key=lambda f: (severity_rank(f), -(f.get('queryTotal') or 0)))


def write_json(out_path, data):
    with out_path.open('w', encoding='utf-8') as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)


def write_csv(out_path, rows, fieldnames):
    with out_path.open('w', encoding='utf-8', newline='') as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for r in rows:
            row = {k: (r.get(k, '') if r.get(k) is not None else '') for k in fieldnames}
            writer.writerow(row)


def compact_finding(item):
    row = {k: item.get(k, '') for k in EXPORT_FIELDS}
    row['severity'] = normalize_severity(item.get('severity'))
    row['state'] = normalize_state(item.get('state'))
    row['status'] = normalize_status(item.get('status'))
    return row


def top_files_summary(findings, top_n=25):
    counts = {}
    for f in findings:
        sf = f.get('sourceFile') or ''
        df = f.get('destinationFile') or ''
        sev = normalize_severity(f.get('severity'))
        for file in (sf, df):
            if not file:
                continue
            if file not in counts:
                counts[file] = {'total': 0, **{name: 0 for name in TRACKED_SEVERITIES}}
            counts[file]['total'] += 1
            if sev in counts[file]:
                counts[file][sev] += 1

    rows = []
    for file, stats in counts.items():
        row = {'file': file, 'total': stats['total']}
        for name in TRACKED_SEVERITIES:
            row[name] = stats.get(name, 0)
        rows.append(row)
    rows = sorted(rows, key=lambda r: -r['total'])
    return rows[:top_n]


if __name__ == '__main__':
    findings = load_findings(IN_JSON)
    prioritized = sort_findings(findings)

    compact = [compact_finding(item) for item in prioritized]
    write_json(OUT_PRI_JSON, compact)
    write_csv(OUT_PRI_CSV, compact, EXPORT_FIELDS)

    top_rows = top_files_summary(findings, top_n=50)
    top_fields = ['file', 'total', *TRACKED_SEVERITIES]
    write_csv(OUT_TOPFILES_CSV, top_rows, top_fields)

    print('Wrote', OUT_PRI_JSON)
    print('Wrote', OUT_PRI_CSV)
    print('Wrote', OUT_TOPFILES_CSV)
    print('Severity order: Critical > High > Medium > Low > Info')
