"""Optionally merge live Checkmarx One API data into sast_scan_metadata.json.

Uses the Python standard library only. CX_API_KEY is a JWT refresh token.
The script never prints the key or the access token. Each API call is
isolated so a 403 on one endpoint still saves the rest.
"""
import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
METADATA_PATH = ROOT / 'sast_scan_metadata.json'
SUMMARY_PATH = ROOT / 'sast_findings_summary.json'
DEFAULT_API_BASE = 'https://ast.checkmarx.net'


def configure_stdio():
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, 'reconfigure', None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding='utf-8', errors='replace')
        except Exception:
            pass


def load_dotenv(path):
    """Load KEY=VALUE lines into the environment without overriding existing vars."""
    if not path.is_file():
        return
    for raw in path.read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        if line.startswith('export '):
            line = line[len('export '):].strip()
        key, value = line.split('=', 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def jwt_payload(token):
    parts = str(token or '').split('.')
    if len(parts) < 2 or not parts[1]:
        raise ValueError('CX_API_KEY is not a JWT (expected three dot-separated segments).')
    segment = parts[1]
    padding = '=' * (-len(segment) % 4)
    try:
        decoded = base64.urlsafe_b64decode(segment + padding)
        payload = json.loads(decoded.decode('utf-8'))
    except (ValueError, json.JSONDecodeError) as exc:
        raise ValueError('CX_API_KEY JWT payload could not be decoded.') from exc
    if not isinstance(payload, dict):
        raise ValueError('CX_API_KEY JWT payload is not an object.')
    return payload


def realm_from_issuer(issuer):
    parts = [part for part in urllib.parse.urlparse(issuer).path.split('/') if part]
    if 'realms' in parts:
        index = parts.index('realms')
        if index + 1 < len(parts):
            return parts[index + 1]
    return parts[-1] if parts else ''


def api_base_from_viewer(viewer_link):
    parsed = urllib.parse.urlparse(str(viewer_link or ''))
    if parsed.scheme and parsed.netloc:
        return f'{parsed.scheme}://{parsed.netloc}'
    return ''


def _request(url, token=None, data=None, headers=None, timeout=60):
    """Return (status, body). Body is parsed JSON when possible. Never includes the token."""
    request_headers = {'Accept': 'application/json'}
    if headers:
        request_headers.update(headers)
    if token:
        request_headers['Authorization'] = f'Bearer {token}'
    payload = None
    if data is not None:
        payload = data if isinstance(data, bytes) else data.encode('utf-8')
    request = urllib.request.Request(url, data=payload, headers=request_headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read().decode('utf-8')
            body = json.loads(raw) if raw else {}
            return response.status, body
    except urllib.error.HTTPError as exc:
        return exc.code, None
    except urllib.error.URLError as exc:
        reason = getattr(exc, 'reason', exc)
        return None, str(reason)


def exchange_token(api_key):
    payload = jwt_payload(api_key)
    issuer = str(payload.get('iss') or '').rstrip('/')
    if not issuer:
        raise ValueError('CX_API_KEY JWT has no iss claim.')
    token_url = issuer + '/protocol/openid-connect/token'
    form = urllib.parse.urlencode({
        'grant_type': 'refresh_token',
        'client_id': 'ast-app',
        'refresh_token': api_key,
    }).encode('utf-8')
    status, body = _request(
        token_url,
        data=form,
        headers={'Content-Type': 'application/x-www-form-urlencoded'},
    )
    if status != 200 or not isinstance(body, dict) or not body.get('access_token'):
        raise RuntimeError(f'Token exchange failed (HTTP {status}).')
    return body['access_token'], realm_from_issuer(issuer)


def _path_of(url):
    parsed = urllib.parse.urlparse(url)
    return parsed.path or url


def api_get(url, token, label=None):
    status, body = _request(url, token=token)
    name = label or _path_of(url)
    if status != 200 or body is None:
        print(f'WARNING: GET {name} returned HTTP {status}')
        return {'ok': False, 'status': status}
    print(f'GET {name} HTTP {status}')
    return {'ok': True, 'status': status, 'body': body}


def _duration_seconds(detail):
    if not isinstance(detail, dict):
        return None
    raw = detail.get('duration')
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return round(raw / 1_000_000_000, 2) if raw > 10_000_000 else round(float(raw), 2)
    start = _parse_time(detail.get('startDate') or detail.get('startTime') or detail.get('startedOn'))
    end = _parse_time(detail.get('endDate') or detail.get('endTime') or detail.get('finishedOn'))
    if start and end and end >= start:
        return round((end - start).total_seconds(), 2)
    return None


def _parse_time(value):
    if not value or not isinstance(value, str):
        return None
    text = value.replace('Z', '+00:00')
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _severity_map(block):
    counts = {}
    if not isinstance(block, dict):
        return counts
    counters = block.get('severityCounters') or block.get('severityStatusCounters') or []
    if isinstance(block.get('severitiesBreakdown'), list):
        counters = block['severitiesBreakdown']
    for item in counters:
        if not isinstance(item, dict):
            continue
        name = str(item.get('severity') or item.get('level') or '').strip()
        if not name:
            continue
        value = item.get('counter', item.get('count', item.get('value', 0)))
        counts[name.upper()] = value
    return counts


def normalize_scan(body):
    if not isinstance(body, dict):
        return {}
    details = []
    for item in body.get('statusDetails') or []:
        if not isinstance(item, dict):
            continue
        details.append({
            'name': item.get('name') or item.get('scanner') or item.get('engine') or '',
            'status': item.get('status') or '',
            'startDate': item.get('startDate') or item.get('startTime') or '',
            'endDate': item.get('endDate') or item.get('endTime') or '',
            'durationSeconds': _duration_seconds(item),
        })
    engines = body.get('engines') or [item['name'] for item in details if item.get('name')]
    return {
        'engines': engines,
        'statusDetails': details,
        'sourceType': body.get('sourceType') or '',
        'sourceOrigin': body.get('sourceOrigin') or '',
        'branch': body.get('branch') or '',
        'tags': body.get('tags') or {},
        'status': body.get('status') or '',
    }


def normalize_project(body):
    if not isinstance(body, dict):
        return {}
    return {
        'groups': body.get('groups') or [],
        'tags': body.get('tags') or {},
        'criticality': body.get('criticality'),
        'repoUrl': body.get('repoUrl') or body.get('repoURL') or '',
        'mainBranch': body.get('mainBranch') or '',
        'applicationIds': body.get('applicationIds') or body.get('applicationIDs') or [],
    }


def normalize_sast_metadata(body):
    if not isinstance(body, dict):
        return {}
    return {
        'engineVersion': body.get('engineVersion') or body.get('sastEngineVersion') or body.get('version') or '',
        'isIncremental': body.get('isIncremental'),
        'preset': body.get('presetName') or body.get('preset') or '',
        'loc': body.get('loc') or body.get('scannedLoc') or body.get('totalLoc'),
        'fileCount': body.get('fileCount') or body.get('scannedFiles') or body.get('totalFiles'),
        'queryPreset': body.get('queryPreset') or '',
        'raw': body,
    }


def _scan_list(body):
    if isinstance(body, list):
        return body
    if isinstance(body, dict):
        for key in ('scans', 'value', 'items'):
            if isinstance(body.get(key), list):
                return body[key]
    return []


def _summary_rows(body):
    if isinstance(body, list):
        return body
    if isinstance(body, dict):
        for key in ('scansSummaries', 'scansResults', 'results', 'summaries', 'scans'):
            if isinstance(body.get(key), list):
                return body[key]
    return []


def normalize_scan_summary(row):
    """Current-scan slice of GET /api/scan-summary scansSummaries[]."""
    if not isinstance(row, dict):
        return {}
    sast = row.get('sastCounters') if isinstance(row.get('sastCounters'), dict) else {}
    api_sec = row.get('apiSecCounters') if isinstance(row.get('apiSecCounters'), dict) else {}
    packages = row.get('scaPackagesCounters') if isinstance(row.get('scaPackagesCounters'), dict) else {}
    return {
        'sastComplianceCounters': sast.get('complianceCounters') or [],
        'apiSec': {
            'apiSecTotal': api_sec.get('apiSecTotal'),
            'riskLevel': api_sec.get('riskLevel') or '',
        },
        'scaSupplyChain': {
            'totalPackages': packages.get('totalCounter'),
            'outdatedPackages': packages.get('outdatedCounter'),
            'licenseCounters': packages.get('licenseCounters') or [],
            'vulnerablePackages': packages.get('packageCounters') or [],
        },
    }


def find_summary_row(summary_body, scan_id):
    wanted = str(scan_id or '')
    for row in _summary_rows(summary_body if isinstance(summary_body, (dict, list)) else []):
        if not isinstance(row, dict):
            continue
        row_id = str(row.get('scanId') or row.get('scan_id') or row.get('id') or '')
        if row_id == wanted:
            return row
    return None


def normalize_policy_evaluation(body):
    if not isinstance(body, dict):
        return {}
    return {
        'status': body.get('status'),
        'breakBuild': body.get('breakBuild'),
        'policies': body.get('policies') or [],
    }


def _count_int(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    return int(value)


def _scanned_files_per_language(files):
    """Keep Checkmarx's language-first map: {"CSharp": {"goodFiles": 816, ...}}."""
    if not isinstance(files, dict):
        return {}
    cleaned = {}
    for language, counts in files.items():
        if not isinstance(language, str) or not language or not isinstance(counts, dict):
            continue
        cleaned[language] = {
            'goodFiles': _count_int(counts.get('goodFiles')),
            'partiallyGoodFiles': _count_int(counts.get('partiallyGoodFiles')),
            'badFiles': _count_int(counts.get('badFiles')),
        }
    return cleaned


def normalize_sast_metrics(body):
    if not isinstance(body, dict):
        return {}
    return {
        'totalScannedFilesCount': body.get('totalScannedFilesCount'),
        'totalScannedLoc': body.get('totalScannedLoc'),
        'domObjectsPerLanguage': body.get('domObjectsPerLanguage') or {},
        'successfullLocPerLanguage': body.get('successfullLocPerLanguage') or {},
        'failedLocPerLanguage': body.get('failedLocPerLanguage') or {},
        'scannedFilesPerLanguage': _scanned_files_per_language(body.get('scannedFilesPerLanguage')),
        'fileCountOfDetectedButNotScannedLanguages': body.get('fileCountOfDetectedButNotScannedLanguages') or {},
    }


def build_scan_history(scans_body, summary_body):
    summaries = {}
    for row in _summary_rows(summary_body if isinstance(summary_body, (dict, list)) else []):
        if not isinstance(row, dict):
            continue
        scan_id = str(row.get('scanId') or row.get('scan_id') or row.get('id') or '')
        if not scan_id:
            continue
        sast_block = row.get('sastCounters') or row.get('sast') or {}
        sca_block = row.get('scaCounters') or row.get('sca') or {}
        summaries[scan_id] = {
            'sast': _severity_map(sast_block),
            'sca': _severity_map(sca_block),
        }
    history = []
    for scan in _scan_list(scans_body):
        if not isinstance(scan, dict):
            continue
        status = str(scan.get('status') or '').lower()
        if status and status not in {'completed', 'done', 'success'}:
            continue
        scan_id = str(scan.get('id') or scan.get('scanId') or '')
        history.append({
            'scanId': scan_id,
            'date': scan.get('createdAt') or scan.get('finishedAt') or scan.get('updatedAt') or '',
            'status': scan.get('status') or '',
            'sastSeverityCounts': summaries.get(scan_id, {}).get('sast', {}),
            'scaSeverityCounts': summaries.get(scan_id, {}).get('sca', {}),
        })
        if len(history) >= 10:
            break
    return history


def unique_similarity_ids(summary_path):
    if not summary_path.is_file():
        return []
    with summary_path.open('r', encoding='utf-8') as fh:
        rows = json.load(fh)
    found = []
    seen = set()
    if not isinstance(rows, list):
        return found
    for row in rows:
        if not isinstance(row, dict):
            continue
        similarity = row.get('similarityId')
        if similarity in (None, ''):
            continue
        key = str(similarity)
        if key in seen:
            continue
        seen.add(key)
        found.append(key)
    return found


def enrich(api_key, api_base_url=None, project_id=None, scan_id=None, include_predicates=False):
    configure_stdio()
    if not METADATA_PATH.is_file():
        print('Metadata file not found:', METADATA_PATH)
        print('Run extract_sast_findings.py first.')
        return 1
    with METADATA_PATH.open('r', encoding='utf-8') as fh:
        metadata = json.load(fh)
    scan_info = metadata.get('scanInformation') if isinstance(metadata, dict) else {}
    if not isinstance(scan_info, dict):
        scan_info = {}
    project_id = project_id or scan_info.get('projectId') or ''
    scan_id = scan_id or scan_info.get('scanId') or ''
    if not project_id or not scan_id:
        print('projectId and scanId are required. Pass --project-id and --scan-id, or re-extract the scan report.')
        return 1

    base = (api_base_url or api_base_from_viewer(scan_info.get('viewerLink')) or DEFAULT_API_BASE).rstrip('/')
    try:
        access_token, realm = exchange_token(api_key)
    except (ValueError, RuntimeError) as exc:
        print('ERROR:', exc)
        return 1
    print(f'Authenticated to Checkmarx One realm "{realm}" at {base}')

    quoted_project = urllib.parse.quote(str(project_id), safe='')
    quoted_scan = urllib.parse.quote(str(scan_id), safe='')

    scan_result = api_get(f'{base}/api/scans/{quoted_scan}', access_token, label='/api/scans/{scanId}')
    project_result = api_get(f'{base}/api/projects/{quoted_project}', access_token, label='/api/projects/{projectId}')
    sast_meta_result = api_get(f'{base}/api/sast-metadata/{quoted_scan}', access_token, label='/api/sast-metadata/{scanId}')
    sast_metrics_result = api_get(
        f'{base}/api/sast-metadata/{quoted_scan}/metrics',
        access_token,
        label='/api/sast-metadata/{scanId}/metrics',
    )
    scans_result = api_get(
        f'{base}/api/scans?project-id={quoted_project}&limit=10',
        access_token,
        label='/api/scans',
    )

    history = []
    summary_body = None
    summary_result = {'ok': False, 'status': None}
    scan_ids = []
    if scans_result.get('ok'):
        for scan in _scan_list(scans_result.get('body')):
            if isinstance(scan, dict) and (scan.get('id') or scan.get('scanId')):
                status = str(scan.get('status') or '').lower()
                if status and status not in {'completed', 'done', 'success'}:
                    continue
                scan_ids.append(str(scan.get('id') or scan.get('scanId')))
            if len(scan_ids) >= 10:
                break
    if str(scan_id) not in scan_ids:
        scan_ids.insert(0, str(scan_id))
    if scan_ids:
        joined = urllib.parse.quote(','.join(scan_ids), safe=',')
        summary_result = api_get(
            f'{base}/api/scan-summary?scan-ids={joined}',
            access_token,
            label='/api/scan-summary',
        )
        if summary_result.get('ok'):
            summary_body = summary_result.get('body')
    if scans_result.get('ok'):
        history = build_scan_history(scans_result.get('body'), summary_body if summary_body is not None else {})
    if summary_result.get('ok'):
        current_row = find_summary_row(summary_body, scan_id)
        scan_summary = normalize_scan_summary(current_row) if current_row else {
            'ok': False,
            'status': summary_result.get('status'),
            'error': 'current scan was not present in scansSummaries',
        }
    else:
        scan_summary = summary_result

    policy_result = api_get(
        f'{base}/api/policy_management_service_uri/evaluation?astProjectId={quoted_project}&scanId={quoted_scan}',
        access_token,
        label='/api/policy_management_service_uri/evaluation',
    )

    enrichment = {
        'enrichedAt': datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        'apiBaseUrl': base,
        'realm': realm,
        'scan': normalize_scan(scan_result.get('body')) if scan_result.get('ok') else scan_result,
        'project': normalize_project(project_result.get('body')) if project_result.get('ok') else project_result,
        'sastMetadata': normalize_sast_metadata(sast_meta_result.get('body')) if sast_meta_result.get('ok') else sast_meta_result,
        'sastMetrics': normalize_sast_metrics(sast_metrics_result.get('body')) if sast_metrics_result.get('ok') else sast_metrics_result,
        'scanSummary': scan_summary,
        'scanHistory': history if scans_result.get('ok') else {'ok': False, 'status': scans_result.get('status'), 'scans': []},
        'policyEvaluation': normalize_policy_evaluation(policy_result.get('body')) if policy_result.get('ok') else policy_result,
    }

    if include_predicates:
        predicates = []
        similarity_ids = unique_similarity_ids(SUMMARY_PATH)
        print(f'Fetching predicates for {len(similarity_ids)} similarity id(s)')
        for similarity in similarity_ids:
            quoted_similarity = urllib.parse.quote(similarity, safe='')
            result = api_get(
                f'{base}/api/sast-results-predicates/{quoted_similarity}?project-ids={quoted_project}',
                access_token,
            )
            if result.get('ok'):
                predicates.append({'similarityId': similarity, 'predicates': result.get('body')})
            else:
                predicates.append({'similarityId': similarity, 'ok': False, 'status': result.get('status')})
        enrichment['predicates'] = predicates

    metadata['cxApiEnrichment'] = enrichment
    with METADATA_PATH.open('w', encoding='utf-8') as fh:
        json.dump(metadata, fh, indent=2, ensure_ascii=False)
    print('Updated', METADATA_PATH)
    print('API sections:', ', '.join((
        'scan', 'project', 'sastMetadata', 'sastMetrics', 'scanSummary', 'scanHistory', 'policyEvaluation',
    )))
    return 0


def main(argv=None):
    configure_stdio()
    load_dotenv(ROOT / '.env')
    parser = argparse.ArgumentParser(description='Enrich sast_scan_metadata.json from the Checkmarx One API')
    parser.add_argument('--api-key', default=None, help='JWT refresh token. Defaults to CX_API_KEY in the environment or .env.')
    parser.add_argument('--api-base-url', default=None, help='Checkmarx One host. Defaults to the viewer link host.')
    parser.add_argument('--project-id', default=None, help='Override projectId from sast_scan_metadata.json.')
    parser.add_argument('--scan-id', default=None, help='Override scanId from sast_scan_metadata.json.')
    parser.add_argument('--include-predicates', action='store_true', help='Also fetch triage predicates for each similarity id.')
    args = parser.parse_args(argv)
    api_key = args.api_key or os.environ.get('CX_API_KEY') or ''
    if not str(api_key).strip():
        print('CX_API_KEY is not set. Add it to .env or pass --api-key. No metadata was changed.')
        return 1
    return enrich(
        api_key=str(api_key).strip(),
        api_base_url=args.api_base_url,
        project_id=args.project_id,
        scan_id=args.scan_id,
        include_predicates=args.include_predicates,
    )


if __name__ == '__main__':
    sys.exit(main())
