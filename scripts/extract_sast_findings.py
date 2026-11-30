"""Extract SAST findings from a Checkmarx One json-v2 scan report.

json-v2 matches the scan report downloaded from the Checkmarx One UI
(Cx_ScanReport_*.json). SAST queries live under scanResults.resultsList,
with one entry per vulnerability instance. Severity, state, and status
are normalized to a stable label so later steps can filter and sort
without caring whether the export used HIGH / NOT_EXPLOITABLE or
"High" / "Not Exploitable".
"""
import argparse
import csv
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_JSON = ROOT / 'sast_findings_summary.json'
OUT_CSV = ROOT / 'sast_findings_summary.csv'

OUTPUT_FIELDS = [
    'vulnerabilityType',
    'queryDescriptionLink',
    'cweId',
    'queryTotal',
    'status',
    'state',
    'severity',
    'foundDate',
    'firstFoundDate',
    'sourceFile',
    'sourceLine',
    'sourceNode',
    'sourceCodeSnippet',
    'destinationFile',
    'destinationLine',
    'destinationNode',
    'destinationCodeSnippet',
    'resultViewerLink',
]

# Canonical severity labels. Info collapses Information / Informational.
_SEVERITY_CANON = {
    'critical': 'Critical',
    'high': 'High',
    'medium': 'Medium',
    'low': 'Low',
    'info': 'Info',
    'information': 'Info',
    'informational': 'Info',
}

# json-v2 status FIXED is the engine enum for a resolved result.
_INACTIVE_STATES = {'not exploitable'}
_INACTIVE_STATUSES = {'resolved', 'fixed'}


def configure_stdio():
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, 'reconfigure', None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding='utf-8', errors='replace')
        except Exception:
            pass


def _collapse(value):
    if value is None:
        return ''
    text = str(value).strip().replace('_', ' ').replace('-', ' ')
    return re.sub(r'\s+', ' ', text).strip()


def normalize_label(value):
    """Title-case a state or status: NOT_EXPLOITABLE -> Not Exploitable."""
    text = _collapse(value)
    if not text:
        return ''
    return ' '.join(part.capitalize() for part in text.split(' '))


def normalize_state(value):
    return normalize_label(value)


def normalize_status(value):
    return normalize_label(value)


def normalize_severity(value):
    text = _collapse(value)
    if not text:
        return ''
    return _SEVERITY_CANON.get(text.lower(), normalize_label(text))


def is_inactive_finding(finding):
    """True when triage state is Not Exploitable or status is Resolved/Fixed."""
    if not isinstance(finding, dict):
        return False
    state = normalize_state(finding.get('state')).casefold()
    status = normalize_status(finding.get('status')).casefold()
    return state in _INACTIVE_STATES or status in _INACTIVE_STATUSES


def short(s, n=200):
    if s is None:
        return ''
    text = str(s).strip().replace('\n', ' ').replace('\r', ' ')
    return text[:n]


def is_project_report(report):
    """True for a Checkmarx summary Project Report, which has no SAST findings."""
    if not isinstance(report, dict):
        return False
    if 'Project Report' in str(report.get('reportType', '')):
        return True
    return 'projectsOverview' in report and 'scanResults' not in report


def project_report_context(report):
    """Return (projectName, lastScanId) from the first project branch, when present."""
    if not isinstance(report, dict):
        return '', ''
    overview = report.get('projectsOverview')
    if not isinstance(overview, dict):
        return '', ''
    projects = overview.get('projectsList')
    project = projects[0] if isinstance(projects, list) and projects and isinstance(projects[0], dict) else {}
    branches = project.get('projectBranchesOverview')
    branch = branches[0] if isinstance(branches, list) and branches and isinstance(branches[0], dict) else {}
    last_scan = branch.get('lastScan') if isinstance(branch.get('lastScan'), dict) else {}
    project_name = project.get('projectName') or branch.get('projectName') or last_scan.get('projectName') or ''
    last_scan_id = last_scan.get('lastScanId') or ''
    return str(project_name).strip(), str(last_scan_id).strip()


def _peek_report_kind(path):
    """Classify a report from its header. Falls back to a full parse if the keys are not near the start."""
    head = path.read_bytes()[:262144].decode('utf-8', errors='replace')
    type_match = re.search(r'"reportType"\s*:\s*"(.*?)"', head)
    report_type = type_match.group(1) if type_match else ''
    has_scan = re.search(r'"scanResults"\s*:', head) is not None
    has_projects = re.search(r'"projectsOverview"\s*:', head) is not None
    hint = {}
    if report_type:
        hint['reportType'] = report_type
    if has_projects:
        hint['projectsOverview'] = {}
    if has_scan:
        hint['scanResults'] = {}
    if is_project_report(hint):
        return 'project'
    if has_scan:
        return 'scan'
    if path.stat().st_size <= 262144:
        return 'other'
    try:
        with path.open('r', encoding='utf-8') as fh:
            report = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return 'other'
    if is_project_report(report):
        return 'project'
    if isinstance(report, dict) and 'scanResults' in report:
        return 'scan'
    return 'other'


def partition_reports(root):
    """Split Cx_ScanReport_*.json files into scan, project, and other, oldest first."""
    matches = [p for p in Path(root).glob('Cx_ScanReport_*.json') if p.is_file()]
    matches.sort(key=lambda p: (p.stat().st_mtime, p.name))
    scan, project, other = [], [], []
    for path in matches:
        kind = _peek_report_kind(path)
        if kind == 'scan':
            scan.append(path)
        elif kind == 'project':
            project.append(path)
        else:
            other.append(path)
    return scan, project, other


def list_reports(root):
    """Scan Reports only (those with scanResults). Project Reports are skipped."""
    scan, _project, _other = partition_reports(root)
    return scan


def resolve_report(report_path):
    """Return the report path and whether it was auto-selected.

    Auto-selection prefers the newest Scan Report (scanResults present).
    Summary Project Reports are skipped when a Scan Report exists. If the
    folder only contains Project Reports, the newest one is returned so
    main() can print export instructions without writing summary files.
    """
    if report_path:
        candidate = Path(report_path)
        if not candidate.is_file():
            alt = ROOT / report_path
            if alt.is_file():
                candidate = alt
        return candidate, False

    scan, project, other = partition_reports(ROOT)
    if scan:
        return scan[-1], True
    if project:
        return project[-1], True
    if other:
        return other[-1], True
    return None, True


def reject_project_report(report, report_file):
    """Explain how to export a Scan Report. Does not write summary files."""
    project_name, last_scan_id = project_report_context(report)
    print(f'ERROR: "{report_file.name}" is a Checkmarx Project Report, not a Scan Report.')
    print(
        'A Project Report is a summary. It does not include individual SAST findings, '
        'lines, nodes, or result links, so this pipeline cannot use it.'
    )
    if project_name:
        print(f'Project name: {project_name}')
    if last_scan_id:
        print(f'Last scan id: {last_scan_id}')
    if project_name or last_scan_id:
        print('Export that scan as a Scan Report (JSON), not the project summary.')
    print('In Checkmarx One, open Scan History -> Customize Report and download a Scan Report (JSON).')
    print('Include the Critical, High, Medium, and Low severities.')
    print('Existing sast_findings_summary.json and sast_findings_summary.csv were not modified.')
    return 1


def _is_sast_query(query):
    kind = query.get('type') or query.get('scanner') or query.get('engine')
    if kind is None or str(kind).strip() == '':
        return True
    return str(kind).strip().casefold() == 'sast'


def _iter_queries(report):
    """Yield SAST query objects from a json-v2 (UI) scan report.

    Primary shape: scanResults.resultsList[].
    Older exports nest queries under scanResults.sast.languages[].queries.
    """
    scan_results = report.get('scanResults') or {}
    if not isinstance(scan_results, dict):
        return

    results_list = scan_results.get('resultsList')
    if isinstance(results_list, list):
        for query in results_list:
            if isinstance(query, dict) and _is_sast_query(query):
                yield query
        return

    sast = scan_results.get('sast') or {}
    if isinstance(sast, dict):
        for language in sast.get('languages') or []:
            if not isinstance(language, dict):
                continue
            for query in language.get('queries') or []:
                if isinstance(query, dict):
                    yield query


def _node(vuln, index):
    nodes = vuln.get('nodes')
    if not isinstance(nodes, list) or not nodes:
        return {}
    node = nodes[index]
    return node if isinstance(node, dict) else {}


def _pick(primary, node, keys):
    if primary not in (None, ''):
        return primary
    for key in keys:
        value = node.get(key)
        if value not in (None, ''):
            return value
    return '' if primary is None else primary


def _cwe(query, vuln):
    for source in (vuln, query):
        value = source.get('cweId')
        if value not in (None, ''):
            return value
    for source in (vuln, query):
        details = source.get('vulnerabilityDetails')
        if isinstance(details, dict) and details.get('cweId') not in (None, ''):
            return details.get('cweId')
    return ''


def _finding_from_vulnerability(query, vuln):
    source = _node(vuln, 0)
    dest = _node(vuln, -1)
    link = vuln.get('resultViewerLink') or ''
    if isinstance(link, str):
        link = link.strip()
    query_link = query.get('queryDescriptionLink') or vuln.get('queryDescriptionLink') or ''
    if isinstance(query_link, str):
        query_link = query_link.strip()

    qname = query.get('queryName') or vuln.get('queryName') or ''
    if isinstance(qname, str):
        qname = qname.strip()

    return {
        'vulnerabilityType': qname,
        'queryDescriptionLink': query_link,
        'cweId': _cwe(query, vuln),
        'queryTotal': query.get('vulnerabilitiesTotal'),
        'status': normalize_status(vuln.get('status')),
        'state': normalize_state(vuln.get('state')),
        'severity': normalize_severity(vuln.get('severity') or query.get('severity')),
        'foundDate': vuln.get('foundDate'),
        'firstFoundDate': vuln.get('firstFoundDate'),
        'sourceFile': _pick(vuln.get('sourceFileName'), source, ('fileName', 'file')),
        'sourceLine': _pick(vuln.get('sourceLine'), source, ('line',)),
        'sourceNode': _pick(vuln.get('sourceNode'), source, ('name', 'method', 'fullName')),
        'sourceCodeSnippet': short(_pick(vuln.get('sourceCode'), source, ('code',))),
        'destinationFile': _pick(vuln.get('destinationFileName'), dest, ('fileName', 'file')),
        'destinationLine': _pick(vuln.get('destinationLine'), dest, ('line',)),
        'destinationNode': _pick(vuln.get('destinationNode'), dest, ('name', 'method', 'fullName')),
        'destinationCodeSnippet': short(_pick(vuln.get('destinationCode'), dest, ('code',))),
        'resultViewerLink': link,
    }


def extract_findings(report):
    findings = []
    for query in _iter_queries(report):
        vulnerabilities = query.get('vulnerabilities') or []
        if not isinstance(vulnerabilities, list):
            continue
        for vuln in vulnerabilities:
            if isinstance(vuln, dict):
                findings.append(_finding_from_vulnerability(query, vuln))
    return findings


def write_outputs(findings):
    with OUT_JSON.open('w', encoding='utf-8') as fh:
        json.dump(findings, fh, indent=2, ensure_ascii=False)

    fieldnames = list(OUTPUT_FIELDS)
    with OUT_CSV.open('w', encoding='utf-8', newline='') as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for rec in findings:
            writer.writerow({k: ('' if rec.get(k) is None else rec.get(k)) for k in fieldnames})

    print('Wrote', OUT_JSON)
    print('Wrote', OUT_CSV)


def main(report_path: str | None = None):
    configure_stdio()
    report_file, auto = resolve_report(report_path)
    if report_file is None:
        print(f'No Cx_ScanReport_*.json file found in {ROOT}')
        print('Pass --report / -r with the path to a Checkmarx One json-v2 scan report.')
        return 1

    if auto:
        scan_reports, project_reports, other_reports = partition_reports(ROOT)
        total = len(scan_reports) + len(project_reports) + len(other_reports)
        print(f'Found {total} Cx_ScanReport_*.json file(s) in {ROOT}')
        if scan_reports and project_reports:
            print(
                f'Skipping {len(project_reports)} Project Report file(s). '
                'A Project Report is a summary and has no per-finding SAST data.'
            )
            print(f'Using newest Scan Report: {report_file.resolve()}')
        else:
            print(f'Parsing newest report: {report_file.resolve()}')
    else:
        print(f'Parsing report: {report_file.resolve()}')

    if not report_file.is_file():
        print('Report not found:', report_file)
        return 1

    try:
        with report_file.open('r', encoding='utf-8') as fh:
            report = json.load(fh)
    except json.JSONDecodeError as exc:
        print(f'Report is not valid JSON: {report_file} ({exc})')
        return 1

    if not isinstance(report, dict):
        print('Report JSON must be an object:', report_file)
        return 1

    if is_project_report(report):
        return reject_project_report(report, report_file)

    findings = extract_findings(report)
    if not findings:
        scan_results = report.get('scanResults')
        print('No SAST findings were extracted.')
        print('Top-level keys:', ', '.join(report.keys()))
        if isinstance(scan_results, dict):
            print('scanResults keys:', ', '.join(scan_results.keys()))

    write_outputs(findings)

    counts = {}
    for rec in findings:
        label = rec.get('severity') or '(blank)'
        counts[label] = counts.get(label, 0) + 1
    summary = ', '.join(f'{name}={counts[name]}' for name in sorted(counts))
    print(f'Extracted {len(findings)} SAST findings' + (f' ({summary})' if summary else ''))
    return 0


if __name__ == '__main__':
    parser = argparse.ArgumentParser(
        description='Extract SAST findings from a Checkmarx One json-v2 scan report'
    )
    parser.add_argument(
        '--report', '-r',
        help='Path to a Checkmarx Scan Report JSON file. When omitted, the newest '
             'Cx_ScanReport_*.json that contains scanResults is used. '
             'Project Reports are skipped when a Scan Report is present.',
        default=None,
    )
    args = parser.parse_args()
    sys.exit(main(args.report) or 0)
