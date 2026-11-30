"""Build localized SAST vulnerability cards in an Excel workbook.

One sheet per requested severity and language. Each sheet has a single
representative card per vulnerability type. Occurrence counts and the
default triage filter run before that deduplication.
"""
import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side

from extract_sast_findings import (
    configure_stdio,
    is_inactive_finding,
    normalize_severity,
)

ROOT = Path(__file__).resolve().parents[1]
IN_JSON = ROOT / 'sast_findings_priority.json'
OUT_XLSX = ROOT / 'sast_high_vulnerabilities.xlsx'
LOCALES_DIR = ROOT / 'scripts' / 'locales'

DEFAULT_SEVERITIES = ['Critical', 'High', 'Medium', 'Low']
DEFAULT_LANGS = ['en', 'es']

TITLE_FILLS = {
    'Critical': PatternFill('solid', fgColor='F4CCCC'),
}
DEFAULT_TITLE_FILL = PatternFill('solid', fgColor='D9D9D9')

LABELS = {
    'en': {
        'title_prefix': 'Vulnerability',
        'details': 'Technical details',
        'origin': 'Source file',
        'dest': 'Destination file',
        'line': 'Line:',
        'affected': 'Affected element:',
        'destination_element': 'Destination element:',
        'occurrences': 'Occurrences in scan:',
        'link': 'Checkmarx link:',
        'risk': 'Risk description',
        'impact': 'Potential impact',
        'recs': 'Recommendations',
        'occ_one': 'occurrence',
        'occ_many': 'occurrences',
        'no_cwe': 'no CWE id',
        'no_link': 'not available on this finding',
        'empty': 'No {sev} severity SAST findings found',
    },
    'es': {
        'title_prefix': 'Vulnerabilidad',
        'details': 'Detalles técnicos',
        'origin': 'Archivo origen',
        'dest': 'Archivo destino',
        'line': 'Línea:',
        'affected': 'Elemento afectado:',
        'destination_element': 'Elemento destino:',
        'occurrences': 'Ocurrencias en el escaneo:',
        'link': 'Enlace Checkmarx:',
        'risk': 'Descripción del riesgo',
        'impact': 'Impacto potencial',
        'recs': 'Recomendaciones',
        'occ_one': 'ocurrencia',
        'occ_many': 'ocurrencias',
        'no_cwe': 'sin CWE',
        'no_link': 'no disponible en este hallazgo',
        'empty': 'No se encontraron hallazgos SAST de severidad {sev}',
    },
}

_SEVERITY_ES = {
    'Critical': 'crítica',
    'High': 'alta',
    'Medium': 'media',
    'Low': 'baja',
    'Info': 'informativa',
}

_INVALID_SHEET_CHARS = set(r':\/?*[]')


def load_findings(path):
    with path.open('r', encoding='utf-8') as fh:
        return json.load(fh)


def load_locale(lang):
    """Load scripts/locales/<lang>.json. Returns {} when the file is missing."""
    path = LOCALES_DIR / f'{lang}.json'
    if not path.exists():
        print(f'WARNING: locale file not found: {path}')
        return {}
    with path.open('r', encoding='utf-8') as fh:
        data = json.load(fh)
    return data if isinstance(data, dict) else {}


def labels_for(lang):
    return LABELS.get(lang, LABELS['en'])


def _cwe_label(cwe, lang):
    if cwe not in (None, ''):
        return f'CWE-{cwe}'
    return labels_for(lang)['no_cwe']


def _format_bullets(value):
    if isinstance(value, list):
        items = [str(item).strip() for item in value if str(item).strip()]
        if not items:
            return ''
        return '\n'.join(f'• {item}' for item in items)
    if isinstance(value, str) and value.strip():
        return value.strip()
    return ''


def generic_description(vuln, cwe, query_link, lang):
    labels = labels_for(lang)
    cwe_label = _cwe_label(cwe, lang)
    doc = query_link or labels['no_link']
    if lang == 'es':
        return (
            f'Checkmarx One SAST reportó "{vuln}" ({cwe_label}). '
            'Esta tarjeta usa un texto genérico porque el tipo de vulnerabilidad no tiene una ficha localizada. '
            'Revise la ruta desde el archivo origen hasta el archivo destino en los detalles técnicos. '
            f'Documentación de la consulta: {doc}'
        )
    return (
        f'Checkmarx One SAST reported "{vuln}" ({cwe_label}). '
        'This card uses generic guidance because this vulnerability type has no localized write-up. '
        'Review the path from the source file to the destination file in the technical details. '
        f'Query documentation: {doc}'
    )


def generic_impact(vuln, cwe, lang):
    cwe_label = _cwe_label(cwe, lang)
    if lang == 'es':
        return '\n'.join([
            f'• "{vuln}" fue reportado por Checkmarx One SAST y no tiene un texto de impacto localizado.',
            f'• El impacto práctico depende de si los datos no confiables alcanzan el elemento destino ({cwe_label}).',
            '• Mantenga el hallazgo abierto hasta que se confirme su explotabilidad o se corrija.',
        ])
    return '\n'.join([
        f'• "{vuln}" was reported by Checkmarx One SAST and has no localized impact statement.',
        f'• Practical impact depends on whether untrusted data can reach the destination element ({cwe_label}).',
        '• Keep the finding open until exploitability is confirmed or the code is fixed.',
    ])


def generic_recommendations(vuln, cwe, lang):
    cwe_label = _cwe_label(cwe, lang)
    if lang == 'es':
        return '\n'.join([
            f'• Siga el flujo representativo de "{vuln}" y confirme si el destino queda protegido.',
            f'• Siga la guía de corrección de {cwe_label} y la documentación de la consulta de Checkmarx.',
            '• Vuelva a escanear después del cambio y compruebe que baja el número de ocurrencias.',
        ])
    return '\n'.join([
        f'• Trace the representative flow for "{vuln}" and confirm whether the destination is protected.',
        f'• Follow the remediation guidance for {cwe_label} and the Checkmarx query documentation.',
        '• Re-scan after the change and confirm the occurrence count drops.',
    ])


def card_content(finding, locale, lang):
    """Return title, description, impact, recommendations, cwe text, and whether the locale key is missing."""
    labels = labels_for(lang)
    vuln = (finding.get('vulnerabilityType') or '').strip() or 'Unknown'
    cwe = finding.get('cweId') or ''
    query_link = finding.get('queryDescriptionLink') or ''
    if isinstance(query_link, str):
        query_link = query_link.strip()
    else:
        query_link = str(query_link).strip()

    entry = locale.get(vuln) if isinstance(locale, dict) else None
    if not isinstance(entry, dict):
        return (
            vuln,
            generic_description(vuln, cwe, query_link, lang),
            generic_impact(vuln, cwe, lang),
            generic_recommendations(vuln, cwe, lang),
            f'CWE-{cwe}' if cwe else 'N/A',
            True,
        )

    title = (entry.get('title') or vuln).strip()
    description = (entry.get('risk_description') or '').strip() or generic_description(vuln, cwe, query_link, lang)
    impact = _format_bullets(entry.get('impact')) or generic_impact(vuln, cwe, lang)
    recs = _format_bullets(entry.get('recommendations')) or generic_recommendations(vuln, cwe, lang)
    cwe_text = (entry.get('cwe') or '').strip() if isinstance(entry.get('cwe'), str) else entry.get('cwe')
    if not cwe_text:
        cwe_text = f'CWE-{cwe}' if cwe else 'N/A'
    return title, description, impact, recs, cwe_text, False


def _write_then_merge(ws, row, start_col, end_row, end_col, value):
    """Write the value to the top-left cell, then merge. Never writes into a merged child."""
    cell = ws.cell(row=row, column=start_col, value=value)
    if end_row != row or end_col != start_col:
        ws.merge_cells(start_row=row, start_column=start_col, end_row=end_row, end_column=end_col)
    return cell


def _sheet_title(sev, lang, used):
    raw = f'{sev} ({lang.upper()})'
    cleaned = ''.join(ch for ch in raw if ch not in _INVALID_SHEET_CHARS).strip() or 'Sheet'
    title = cleaned[:31]
    base = title
    n = 2
    while title in used:
        suffix = f' {n}'
        title = base[:31 - len(suffix)] + suffix
        n += 1
    used.add(title)
    return title


def _empty_message(lang, sev):
    labels = labels_for(lang)
    shown = _SEVERITY_ES.get(sev, sev.lower()) if lang == 'es' else sev.lower()
    return labels['empty'].format(sev=shown)


def _display_file(value):
    """Blank source or destination paths are shown as N/A."""
    if value is None:
        return 'N/A'
    text = str(value).strip()
    return text or 'N/A'


def _display_line(value):
    """Non-positive lines (0, -1) and blanks are shown as N/A."""
    if value is None or isinstance(value, bool):
        return 'N/A'
    if isinstance(value, (int, float)):
        return 'N/A' if int(value) <= 0 else str(int(value))
    text = str(value).strip()
    if not text:
        return 'N/A'
    try:
        number = int(text)
    except ValueError:
        return text
    return 'N/A' if number <= 0 else str(number)


def make_card(ws, start_row, finding, locale=None, lang='en', occurrence_count=1):
    bold = Font(bold=True)
    center = Alignment(horizontal='center', vertical='center', wrap_text=True)
    top = Alignment(wrap_text=True, vertical='top')
    thin = Side(border_style='thin', color='000000')
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    labels = labels_for(lang)

    vuln_key = (finding.get('vulnerabilityType') or '').strip() or 'Unknown'
    severity = normalize_severity(finding.get('severity')) or 'Unknown'
    title_text, description_text, impact_text, rec_text, cwe_text, missing_locale = card_content(
        finding, locale or {}, lang
    )

    count = int(occurrence_count or 0)
    unit = labels['occ_one'] if count == 1 else labels['occ_many']
    title_value = f"{labels['title_prefix']} {severity} — {title_text} ({count} {unit})"
    title_fill = TITLE_FILLS.get(severity, DEFAULT_TITLE_FILL)

    # Title row (A..E). Value goes on A before the merge.
    title_cell = ws.cell(row=start_row, column=1, value=title_value)
    title_cell.font = Font(bold=True, size=12, color='000000')
    title_cell.fill = title_fill
    for col in range(1, 6):
        ws.cell(row=start_row, column=col).fill = title_fill
    ws.merge_cells(start_row=start_row, start_column=1, end_row=start_row, end_column=5)

    header_row = start_row + 1
    origin_header_cell = _write_then_merge(ws, header_row, 2, header_row, 5, labels['origin'])
    origin_header_cell.font = bold

    origin_row = header_row + 1
    _write_then_merge(ws, origin_row, 2, origin_row, 5, _display_file(finding.get('sourceFile')))
    _write_then_merge(ws, origin_row + 1, 2, origin_row + 1, 5, f"{labels['line']} {_display_line(finding.get('sourceLine'))}")
    _write_then_merge(
        ws, origin_row + 2, 2, origin_row + 2, 5,
        f"{labels['affected']} {finding.get('sourceNode') or ''}",
    )

    dest_header_row = origin_row + 3
    dest_header_cell = _write_then_merge(ws, dest_header_row, 2, dest_header_row, 5, labels['dest'])
    dest_header_cell.font = bold

    dest_row = dest_header_row + 1
    _write_then_merge(ws, dest_row, 2, dest_row, 5, _display_file(finding.get('destinationFile')))
    _write_then_merge(ws, dest_row + 1, 2, dest_row + 1, 5, f"{labels['line']} {_display_line(finding.get('destinationLine'))}")
    _write_then_merge(
        ws, dest_row + 2, 2, dest_row + 2, 5,
        f"{labels['destination_element']} {finding.get('destinationNode') or ''}",
    )

    # Extra technical-detail rows. details_end_row follows the last one so the
    # blocks below (description, impact, recommendations, CWE) stay aligned.
    cursor = dest_row + 2
    cursor += 1
    _write_then_merge(ws, cursor, 2, cursor, 5, f"{labels['occurrences']} {count}")

    link = finding.get('resultViewerLink') or ''
    if isinstance(link, str):
        link = link.strip()
    else:
        link = str(link).strip()
    link_row = None
    if link:
        cursor += 1
        link_row = cursor
        _write_then_merge(ws, link_row, 2, link_row, 5, f"{labels['link']} {link}")

    details_end_row = cursor
    details_cell = ws.cell(row=header_row, column=1, value=labels['details'])
    details_cell.font = bold
    ws.merge_cells(start_row=header_row, start_column=1, end_row=details_end_row, end_column=1)

    def add_block(start, label, text):
        end = start + 3
        cell = ws.cell(row=start, column=1, value=label)
        cell.font = bold
        ws.merge_cells(start_row=start, start_column=1, end_row=end, end_column=1)
        _write_then_merge(ws, start, 2, end, 5, text)
        return end

    desc_start = details_end_row + 1
    desc_end = add_block(desc_start, labels['risk'], description_text)
    impact_row = desc_end + 1
    impact_end = add_block(impact_row, labels['impact'], impact_text)
    rec_row = impact_end + 1
    rec_end = add_block(rec_row, labels['recs'], rec_text)

    cve_row = rec_end + 1
    cwe_header = ws.cell(row=cve_row, column=1, value='CWE')
    cwe_header.font = bold
    _write_then_merge(ws, cve_row, 2, cve_row, 5, cwe_text)

    center_rows_a = {start_row, cve_row}
    center_rows_a.update(range(header_row, details_end_row + 1))
    center_rows_a.update(range(desc_start, desc_end + 1))
    center_rows_a.update(range(impact_row, impact_end + 1))
    center_rows_a.update(range(rec_row, rec_end + 1))
    center_rows_b = {header_row, dest_header_row}

    for r in range(start_row, cve_row + 1):
        for c in range(1, 6):
            cell = ws.cell(row=r, column=c)
            if (c == 1 and r in center_rows_a) or (c == 2 and r in center_rows_b):
                cell.alignment = center
            elif r == start_row:
                cell.alignment = center
            else:
                cell.alignment = top
            cell.border = border

    if link_row is not None:
        link_cell = ws.cell(row=link_row, column=2)
        link_cell.hyperlink = link
        link_cell.font = Font(color='0563C1', underline='single')

    return cve_row + 2, vuln_key, missing_locale


def _parse_csv_items(value, normalizer):
    items = []
    for part in (value or '').split(','):
        item = normalizer(part)
        if item and item not in items:
            items.append(item)
    return items


def save_workbook(wb, out_path):
    """Save the workbook, falling back to <stem>.tmp.xlsx when the target is locked."""
    out_path = Path(out_path)
    if out_path.parent and not out_path.parent.exists():
        out_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        wb.save(out_path)
        print('Wrote', out_path)
        return out_path
    except PermissionError:
        fallback = out_path.with_name(out_path.stem + '.tmp.xlsx')
        print(f'WARNING: cannot write "{out_path}" because the file is open or locked.')
        print(f'WARNING: saving to "{fallback}" instead.')
        try:
            wb.save(fallback)
        except PermissionError:
            print(f'ERROR: fallback "{fallback}" is also locked. Close Excel and run again.')
            raise
        print('Wrote', fallback)
        return fallback


def generate(out_path=None, languages=None, severities=None, include_inactive=False):
    configure_stdio()
    if not IN_JSON.exists():
        print('Priority file not found:', IN_JSON)
        print('Run extract_sast_findings.py and prioritize_sast_findings.py first.')
        return None

    if not severities:
        severities = list(DEFAULT_SEVERITIES)
    else:
        normalized = []
        for sev in severities:
            name = normalize_severity(sev)
            if name and name not in normalized:
                normalized.append(name)
        severities = normalized or list(DEFAULT_SEVERITIES)
    if not languages:
        languages = list(DEFAULT_LANGS)
    else:
        normalized_langs = []
        for lang in languages:
            code = str(lang).strip().lower()
            if code and code not in normalized_langs:
                normalized_langs.append(code)
        languages = normalized_langs or list(DEFAULT_LANGS)

    findings = load_findings(IN_JSON)
    severity_set = set(severities)
    selected = []
    excluded = 0
    blank_severity = 0
    for finding in findings:
        sev = normalize_severity(finding.get('severity'))
        if not sev:
            blank_severity += 1
            continue
        if sev not in severity_set:
            continue
        if not include_inactive and is_inactive_finding(finding):
            excluded += 1
            continue
        selected.append(finding)

    if include_inactive:
        print(f'Selected {len(selected)} findings (inactive findings included) for: {", ".join(severities)}')
    else:
        print(f'Selected {len(selected)} findings ({excluded} inactive excluded) for: {", ".join(severities)}')
    if blank_severity:
        print(f'WARNING: skipped {blank_severity} findings with a blank severity')

    counts = defaultdict(int)
    for finding in selected:
        sev = normalize_severity(finding.get('severity'))
        vt = (finding.get('vulnerabilityType') or '').strip() or 'Unknown'
        counts[(sev, vt)] += 1

    groups = {sev: [] for sev in severities}
    seen = {sev: set() for sev in severities}
    for finding in selected:
        sev = normalize_severity(finding.get('severity'))
        vt = (finding.get('vulnerabilityType') or '').strip() or 'Unknown'
        if vt in seen[sev]:
            continue
        seen[sev].add(vt)
        groups[sev].append((finding, counts[(sev, vt)]))

    if out_path is None:
        out_path = OUT_XLSX

    wb = Workbook()
    used_titles = set()
    missing = {lang: set() for lang in languages}
    first = True

    for lang in languages:
        locale = load_locale(lang)
        for sev in severities:
            title = _sheet_title(sev, lang, used_titles)
            if first:
                ws = wb.active
                ws.title = title
                first = False
            else:
                ws = wb.create_sheet(title=title)

            for col in range(1, 6):
                ws.column_dimensions[chr(ord('A') + col - 1)].width = 40

            items = groups.get(sev, [])
            if not items:
                ws.cell(row=1, column=1, value=_empty_message(lang, sev))
                continue

            row = 1
            for finding, count in items:
                row, vuln_key, missing_locale = make_card(
                    ws, row, finding, locale=locale, lang=lang, occurrence_count=count,
                )
                if missing_locale:
                    missing[lang].add(vuln_key)

    saved = save_workbook(wb, out_path)
    print('Sheets:', ', '.join(wb.sheetnames))

    any_missing = False
    for lang in languages:
        keys = sorted(missing.get(lang) or ())
        if not keys:
            continue
        any_missing = True
        print(f'WARNING: unlocalized vulnerabilityType keys for [{lang}] (generic SAST text was used):')
        for key in keys:
            print(f'  - {key}')
    if not any_missing:
        print('Locale coverage: every rendered vulnerability type has a locale entry.')
    return saved


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Generate localized Excel cards from sast_findings_priority.json'
    )
    parser.add_argument(
        '--severities',
        default=','.join(DEFAULT_SEVERITIES),
        help='Comma-separated severities (default: Critical,High,Medium,Low). Info is optional.',
    )
    parser.add_argument(
        '--langs',
        default=','.join(DEFAULT_LANGS),
        help='Comma-separated locale codes (default: en,es).',
    )
    parser.add_argument('--out', default=None, help='Output .xlsx path.')
    parser.add_argument(
        '--include-inactive',
        action='store_true',
        help='Keep findings whose state is Not Exploitable or whose status is Resolved or Fixed.',
    )
    args = parser.parse_args(argv)
    severities = _parse_csv_items(args.severities, normalize_severity)
    languages = _parse_csv_items(args.langs, lambda part: part.strip().lower())
    out = Path(args.out) if args.out else None
    saved = generate(
        out_path=out,
        languages=languages,
        severities=severities,
        include_inactive=args.include_inactive,
    )
    return 0 if saved else 1


if __name__ == '__main__':
    sys.exit(main())
