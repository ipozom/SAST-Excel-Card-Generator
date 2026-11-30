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
OUT_META = ROOT / 'sast_scan_metadata.json'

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
    'similarityId',
    'serviceName',
    'nodeCount',
    'complianceStandards',
]

# Standards the PDF report rolls up. Tags are read from each query's categories.
COMPLIANCE_STANDARDS = (
    'OWASP Top 10 2021',
    'OWASP Top 10 2025',
    'OWASP Top 10 API 2023',
    'PCI DSS v4.0',
)
CONFIG_SERVICE = '(Config / Root)'
SEVERITY_NAMES = ('Critical', 'High', 'Medium', 'Low', 'Info')
_VIEWER_IDS = re.compile(r'/sast-results/([0-9a-fA-F-]{36})/([0-9a-fA-F-]{36})')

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


def service_name(source_file, destination_file):
    """Logical service folder for a finding path.

    `/APIs Graca/LoginIB/...` and `/<RootFolder>/<SubFolder>/...` use the
    service folder (LoginIB, ApiCredicardTI). A blank path is config/root.
    """
    raw = (source_file or '').strip() or (destination_file or '').strip()
    if not raw:
        return CONFIG_SERVICE
    parts = [part for part in str(raw).replace('\\', '/').split('/') if part not in ('', '.')]
    if not parts:
        return CONFIG_SERVICE
    if len(parts) == 1:
        return CONFIG_SERVICE if '.' in parts[0] else parts[0]
    # /Root/file.ext -> the root folder is the service.
    # /Root/Service/... -> Service is the project folder.
    if len(parts) >= 3 or '.' not in parts[1]:
        return parts[1]
    return parts[0]


def compliance_tags(categories):
    """Semicolon-ready tags for the four tracked compliance standards."""
    tags = []
    if not isinstance(categories, list):
        return tags
    allowed = set(COMPLIANCE_STANDARDS)
    for category in categories:
        if isinstance(category, str):
            name, subs = category.strip(), []
        elif isinstance(category, dict):
            name = str(category.get('name') or '').strip()
            subs = category.get('subCategories') or []
        else:
            continue
        if name not in allowed:
            continue
        labels = []
        for sub in subs:
            label = sub.get('name') if isinstance(sub, dict) else sub
            label = str(label or '').strip()
            if label:
                labels.append(label)
        if not labels:
            tags.append(name)
            continue
        for label in labels:
            tags.append(f'{name}: {label}')
    seen = set()
    unique = []
    for tag in tags:
        if tag not in seen:
            seen.add(tag)
            unique.append(tag)
    return unique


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

    source_file = _pick(vuln.get('sourceFileName'), source, ('fileName', 'file'))
    destination_file = _pick(vuln.get('destinationFileName'), dest, ('fileName', 'file'))
    nodes = vuln.get('nodes')
    similarity = vuln.get('similarityId')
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
        'sourceFile': source_file,
        'sourceLine': _pick(vuln.get('sourceLine'), source, ('line',)),
        'sourceNode': _pick(vuln.get('sourceNode'), source, ('name', 'method', 'fullName')),
        'sourceCodeSnippet': short(_pick(vuln.get('sourceCode'), source, ('code',))),
        'destinationFile': destination_file,
        'destinationLine': _pick(vuln.get('destinationLine'), dest, ('line',)),
        'destinationNode': _pick(vuln.get('destinationNode'), dest, ('name', 'method', 'fullName')),
        'destinationCodeSnippet': short(_pick(vuln.get('destinationCode'), dest, ('code',))),
        'resultViewerLink': link,
        'similarityId': '' if similarity is None else similarity,
        'serviceName': service_name(source_file, destination_file),
        'nodeCount': len(nodes) if isinstance(nodes, list) else 0,
        'complianceStandards': '; '.join(compliance_tags(query.get('categories'))),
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


_PACKAGE_VERSION = re.compile(r'^\d')


def _split_package_label(label):
    """Checkmarx package overview labels look like Nuget-Newtonsoft.Json-12.0.2."""
    parts = str(label or '').split('-')
    if len(parts) >= 3 and _PACKAGE_VERSION.match(parts[-1]):
        return '-'.join(parts[1:-1]), parts[-1]
    return str(label or ''), ''


def _engine_count(block):
    if isinstance(block, bool) or block is None:
        return None
    if isinstance(block, (int, float)):
        return int(block)
    if isinstance(block, dict):
        value = block.get('value')
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return int(value)
    return None


def _duration_seconds(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if value > 10_000_000:
        return round(value / 1_000_000_000, 2)
    return round(float(value), 2)


def _header_value(header, *names):
    if not isinstance(header, dict):
        return ''
    for name in names:
        value = header.get(name)
        if value not in (None, ''):
            return value
    return ''


def _parse_viewer_ids(viewer_link, explicit_scan_id):
    """Checkmarx viewer URLs are /sast-results/{projectId}/{scanId}."""
    match = _VIEWER_IDS.search(str(viewer_link or ''))
    project_id = match.group(1) if match else ''
    scan_id = explicit_scan_id or (match.group(2) if match else '')
    return str(scan_id or ''), str(project_id or '')


def _detail_lookup(report):
    by_cwe = {}
    by_name = {}
    for item in report.get('vulnerabilityDetails') or []:
        if not isinstance(item, dict):
            continue
        payload = {
            'risk': item.get('risk') or '',
            'cause': item.get('cause') or '',
            'generalRecommendations': item.get('generalRecommendations') or '',
        }
        cwe = item.get('cweId')
        if cwe not in (None, ''):
            by_cwe[str(cwe)] = payload
        name = str(item.get('vulnerabilityName') or '').strip()
        if name:
            by_name[name] = payload
    return by_cwe, by_name


def _files_of(finding):
    files = []
    for key in ('sourceFile', 'destinationFile'):
        value = finding.get(key)
        if isinstance(value, str):
            value = value.strip()
        if value:
            files.append(str(value))
    return files


def _severity_bucket():
    return {name: 0 for name in SEVERITY_NAMES}


def build_scan_metadata(report, findings):
    """Structured scan context for downstream PDF generators."""
    header = report.get('reportHeader') if isinstance(report.get('reportHeader'), dict) else {}
    scan_info = report.get('scanInformation') if isinstance(report.get('scanInformation'), dict) else {}
    viewer_link = scan_info.get('viewerLink') or ''
    scan_id, project_id = _parse_viewer_ids(viewer_link, scan_info.get('scanId'))
    table = report.get('vulnerabilitiesTable') if isinstance(report.get('vulnerabilitiesTable'), dict) else {}
    totals = table.get('totals') if isinstance(table.get('totals'), dict) else {}
    scanner = report.get('scannerOverview') if isinstance(report.get('scannerOverview'), dict) else {}

    report_metadata = {
        'reportCreationDate': report.get('reportCreationDate') or '',
        'reportType': report.get('reportType') or '',
        'projectName': _header_value(header, 'projectName'),
        'tenantId': _header_value(header, 'tenantId'),
        'scanDate': _header_value(header, 'scanDate'),
        'timezone': _header_value(header, 'timezone'),
        'reportFilters': report.get('reportFilters') if isinstance(report.get('reportFilters'), dict) else {},
    }
    scan_information = {
        'scanId': scan_id,
        'projectId': project_id,
        'scanInitiator': scan_info.get('scanInitiator') or '',
        'scanDurationSeconds': _duration_seconds(scan_info.get('scanDuration')),
        'preset': scan_info.get('preset') or '',
        'sourceOrigin': scan_info.get('sourceOrigin') or '',
        'scanType': scan_info.get('scanType') or '',
        'branch': scan_info.get('branch') or '',
        'viewerLink': viewer_link,
        'scanners': scan_info.get('scanners') or [],
        'scannerStatus': scan_info.get('scannerStatus') or [],
    }
    codebase_metrics = {
        'totalScannedLoc': scan_info.get('totalScannedLoc'),
        'sastScannedLoc': scan_info.get('scannedLoc'),
        'iacScannedLoc': scan_info.get('iacScannedLoc'),
        'totalScannedFiles': scan_info.get('totalScannedFiles'),
        'sastScannedFiles': scan_info.get('scannedFiles'),
        'vulnerableFiles': totals.get('detectedFiles'),
        'sastDensity': scan_info.get('density'),
        'totalDensity': scan_info.get('totalDensity'),
        'languageOverview': report.get('languageOverview') or [],
    }

    severity_counts = {name: {'active': 0, 'inactive': 0} for name in SEVERITY_NAMES}
    status_counts = {'New': 0, 'Recurrent': 0}
    state_counts = {'To Verify': 0, 'Confirmed': 0, 'Urgent': 0}
    services = {}
    type_groups = {}
    compliance = {
        name: {'activeFindings': 0, 'vulnerabilityTypes': set(), 'categories': {}}
        for name in COMPLIANCE_STANDARDS
    }

    for finding in findings:
        severity = finding.get('severity') or 'Info'
        if severity not in severity_counts:
            severity_counts[severity] = {'active': 0, 'inactive': 0}
        inactive = is_inactive_finding(finding)
        severity_counts[severity]['inactive' if inactive else 'active'] += 1

        status = finding.get('status') or ''
        if status:
            status_counts[status] = status_counts.get(status, 0) + 1
        state = finding.get('state') or ''
        if state:
            state_counts[state] = state_counts.get(state, 0) + 1

        if inactive:
            continue

        service = finding.get('serviceName') or CONFIG_SERVICE
        bucket = services.setdefault(service, {
            'serviceName': service,
            **_severity_bucket(),
            'total': 0,
            '_files': set(),
        })
        if severity not in bucket:
            bucket[severity] = 0
        bucket[severity] += 1
        bucket['total'] += 1
        bucket['_files'].update(_files_of(finding))

        type_name = finding.get('vulnerabilityType') or 'Unknown'
        group_key = (severity, type_name)
        group = type_groups.setdefault(group_key, {
            'severity': severity,
            'vulnerabilityType': type_name,
            'cweId': finding.get('cweId') or '',
            'activeOccurrences': 0,
            'queryDescriptionLink': finding.get('queryDescriptionLink') or '',
            '_files': set(),
            '_similarities': set(),
        })
        group['activeOccurrences'] += 1
        if not group['cweId'] and finding.get('cweId') not in (None, ''):
            group['cweId'] = finding.get('cweId')
        if not group['queryDescriptionLink'] and finding.get('queryDescriptionLink'):
            group['queryDescriptionLink'] = finding.get('queryDescriptionLink')
        group['_files'].update(_files_of(finding))
        similarity = finding.get('similarityId')
        if similarity not in (None, ''):
            group['_similarities'].add(str(similarity))

        seen_standards = set()
        for piece in str(finding.get('complianceStandards') or '').split(';'):
            tag = piece.strip()
            if not tag:
                continue
            standard = next((name for name in COMPLIANCE_STANDARDS if tag == name or tag.startswith(name + ':')), '')
            if not standard:
                continue
            block = compliance[standard]
            if standard not in seen_standards:
                block['activeFindings'] += 1
                block['vulnerabilityTypes'].add(type_name)
                seen_standards.add(standard)
            category_name = tag.split(':', 1)[1].strip() if ':' in tag else standard
            category = block['categories'].setdefault(category_name, {
                'name': category_name,
                'activeFindings': 0,
                'vulnerabilityTypes': set(),
            })
            category['activeFindings'] += 1
            category['vulnerabilityTypes'].add(type_name)

    service_rows = []
    for bucket in services.values():
        service_rows.append({
            'serviceName': bucket['serviceName'],
            'Critical': bucket.get('Critical', 0),
            'High': bucket.get('High', 0),
            'Medium': bucket.get('Medium', 0),
            'Low': bucket.get('Low', 0),
            'Info': bucket.get('Info', 0),
            'total': bucket['total'],
            'vulnerableFiles': len(bucket['_files']),
        })
    service_rows.sort(key=lambda row: (
        -row['Critical'], -row['High'], -row['Medium'], -row['Low'], -row['total'], row['serviceName'],
    ))

    by_cwe, by_name = _detail_lookup(report)
    type_rows = []
    for group in type_groups.values():
        cwe_key = str(group['cweId']) if group['cweId'] not in (None, '') else ''
        details = by_name.get(group['vulnerabilityType']) or by_cwe.get(cwe_key) or {
            'risk': '', 'cause': '', 'generalRecommendations': '',
        }
        type_rows.append({
            'severity': group['severity'],
            'vulnerabilityType': group['vulnerabilityType'],
            'cweId': group['cweId'],
            'activeOccurrences': group['activeOccurrences'],
            'affectedFilesCount': len(group['_files']),
            'uniqueSimilarityIdsCount': len(group['_similarities']),
            'queryDescriptionLink': group['queryDescriptionLink'],
            'vulnerabilityDetails': details,
        })
    type_rows.sort(key=lambda row: (
        {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4}.get(row['severity'], 9),
        -row['activeOccurrences'],
        row['vulnerabilityType'],
    ))

    compliance_rows = []
    for standard in COMPLIANCE_STANDARDS:
        block = compliance[standard]
        categories = []
        for category in block['categories'].values():
            categories.append({
                'name': category['name'],
                'activeFindings': category['activeFindings'],
                'vulnerabilityTypes': sorted(category['vulnerabilityTypes']),
            })
        categories.sort(key=lambda item: (-item['activeFindings'], item['name']))
        compliance_rows.append({
            'standard': standard,
            'activeFindings': block['activeFindings'],
            'vulnerabilityTypes': sorted(block['vulnerabilityTypes']),
            'categories': categories,
        })

    resolved = report.get('resolvedVulnerabilities') if isinstance(report.get('resolvedVulnerabilities'), dict) else {}
    sca = report.get('scaScanResults') if isinstance(report.get('scaScanResults'), dict) else {}
    overview_by_identity = {}
    overview_by_name = {}
    for package in report.get('packageOverview') or []:
        if not isinstance(package, dict) or not package.get('packageName'):
            continue
        parsed_name, parsed_version = _split_package_label(package['packageName'])
        overview_by_identity[(parsed_name, parsed_version)] = package
        overview_by_name.setdefault(parsed_name, package)
    packages = []
    seen_packages = set()
    for package in sca.get('packages') or []:
        if not isinstance(package, dict):
            continue
        name = package.get('packageName') or ''
        version = package.get('packageVersion') or ''
        overview = overview_by_identity.get((name, version)) or overview_by_name.get(name) or {}
        seen_packages.add((name, version))
        total = package.get('totalResults')
        if total is None:
            total = overview.get('totalResults')
        packages.append({
            'packageName': name,
            'packageVersion': version,
            'totalResults': total,
            'severityBreakdown': overview.get('severityBreakdown') or [],
        })
    for (name, version), overview in overview_by_identity.items():
        if (name, version) in seen_packages:
            continue
        packages.append({
            'packageName': name,
            'packageVersion': version,
            'totalResults': overview.get('totalResults'),
            'severityBreakdown': overview.get('severityBreakdown') or [],
        })

    metadata = {
        'reportMetadata': report_metadata,
        'scanInformation': scan_information,
        'codebaseMetrics': codebase_metrics,
        'executiveCounts': {
            'scannerOverview': {
                'totalResults': scanner.get('totalResults'),
                'sast': _engine_count(scanner.get('sastResults')),
                'sca': _engine_count(scanner.get('scaResults')),
                'iac': _engine_count(scanner.get('iacResults')),
                'containers': _engine_count(scanner.get('containersResults')),
                'scs': _engine_count(scanner.get('scsResults')),
                'apiSec': _engine_count(scanner.get('apiSecResults')),
            },
            'sastBySeverity': severity_counts,
            'statusOverview': status_counts,
            'stateOverview': state_counts,
            'resolvedTotal': resolved.get('resolvedTotal'),
            'topFiveOldestBySeverity': report.get('topFiveOldestBySeverity') or [],
        },
        'serviceBreakdown': service_rows,
        'vulnerabilityTypesSummary': type_rows,
        'complianceSummary': compliance_rows,
        'scaSummary': {
            'totalResults': sca.get('totalResults'),
            'severitiesBreakdown': sca.get('severitiesBreakdown') or [],
            'packages': packages,
        },
    }
    preserved = _existing_api_enrichment(scan_id)
    if preserved:
        metadata['cxApiEnrichment'] = preserved
    return metadata


def _existing_api_enrichment(scan_id):
    """Keep live API data only when this extract is for the same scan."""
    if not OUT_META.is_file():
        return None
    try:
        with OUT_META.open('r', encoding='utf-8') as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    info = data.get('scanInformation') if isinstance(data.get('scanInformation'), dict) else {}
    existing_scan = str(info.get('scanId') or '')
    if not existing_scan or existing_scan != str(scan_id or ''):
        return None
    block = data.get('cxApiEnrichment')
    return block if isinstance(block, dict) else None


def write_scan_metadata(report, findings):
    metadata = build_scan_metadata(report, findings)
    with OUT_META.open('w', encoding='utf-8') as fh:
        json.dump(metadata, fh, indent=2, ensure_ascii=False)
    print('Wrote', OUT_META)
    print(
        f"Metadata: {len(metadata['serviceBreakdown'])} services, "
        f"{len(metadata['vulnerabilityTypesSummary'])} vulnerability types"
    )
    return metadata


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
    write_scan_metadata(report, findings)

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
