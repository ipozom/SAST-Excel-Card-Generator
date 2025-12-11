import json
import csv
import os
from pathlib import Path

REPORT = Path(__file__).resolve().parents[0].parent / 'Cx_ScanReport_2025-12-01_215932.json'
OUT_JSON = Path(__file__).resolve().parents[0].parent / 'sast_findings_summary.json'
OUT_CSV = Path(__file__).resolve().parents[0].parent / 'sast_findings_summary.csv'

def short(s, n=200):
    if not s:
        return ''
    return (s.strip().replace('\n',' ').replace('\r',' '))[:n]

def main(report_path: str | None = None):
    # Allow overriding the default REPORT path via an argument (useful when multiple scans exist)
    if report_path:
        report_file = Path(report_path)
    else:
        report_file = REPORT

    if not report_file.exists():
        print('Report not found:', report_file)
        return

    with report_file.open('r', encoding='utf-8') as fh:
        j = json.load(fh)

    findings = []

    # SAST results are under scanResults.resultsList
    scan_results = j.get('scanResults', {})
    results_list = scan_results.get('resultsList', [])

    for query in results_list:
        qname = query.get('queryName')
        qdesc = query.get('queryDescriptionLink')
        cwe = query.get('cweId')
        total = query.get('vulnerabilitiesTotal')

        for v in query.get('vulnerabilities', []):
            rec = {
                'vulnerabilityType': qname,
                'queryDescriptionLink': qdesc,
                'cweId': cwe,
                'queryTotal': total,
                'status': v.get('status'),
                'state': v.get('state'),
                'severity': v.get('severity'),
                'foundDate': v.get('foundDate'),
                'firstFoundDate': v.get('firstFoundDate'),
                'sourceFile': v.get('sourceFileName'),
                'sourceLine': v.get('sourceLine'),
                'sourceNode': v.get('sourceNode'),
                'sourceCodeSnippet': short(v.get('sourceCode')),
                'destinationFile': v.get('destinationFileName'),
                'destinationLine': v.get('destinationLine'),
                'destinationNode': v.get('destinationNode'),
                'destinationCodeSnippet': short(v.get('destinationCode')),
                'resultViewerLink': v.get('resultViewerLink')
            }
            findings.append(rec)

    # Save JSON
    with OUT_JSON.open('w', encoding='utf-8') as fh:
        json.dump(findings, fh, indent=2, ensure_ascii=False)

    # Save CSV
    if findings:
        fieldnames = list(findings[0].keys())
        with OUT_CSV.open('w', encoding='utf-8', newline='') as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            for r in findings:
                writer.writerow({k: (v if v is not None else '') for k, v in r.items()})

    print('Wrote', OUT_JSON)
    print('Wrote', OUT_CSV)

if __name__ == '__main__':
    import argparse

    p = argparse.ArgumentParser(description='Extract SAST findings from a Checkmarx Cx One JSON scan')
    p.add_argument('--report', '-r', help='Path to the Cx JSON report file to parse', default=None)
    args = p.parse_args()

    main(args.report)
