import json
from pathlib import Path
from openpyxl import Workbook
from openpyxl.styles import Font, Alignment, PatternFill, Border, Side

ROOT = Path(__file__).resolve().parents[1]
IN_JSON = ROOT / 'sast_findings_priority.json'
OUT_XLSX = ROOT / 'sast_high_vulnerabilities.xlsx'
LOCALES_DIR = ROOT / 'scripts' / 'locales'

# Simple layout that replicates the screenshot card per finding (High severity only)

def load_findings(path):
    with path.open('r', encoding='utf-8') as fh:
        return json.load(fh)


def load_locale(lang):
    """Load a locale file from scripts/locales/<lang>.json. Returns a dict or {} if not found."""
    path = LOCALES_DIR / f"{lang}.json"
    if not path.exists():
        return {}
    with path.open('r', encoding='utf-8') as fh:
        return json.load(fh)


def make_card(ws, start_row, finding, locale=None, lang='en'):
    # Styles
    bold = Font(bold=True)
    header_fill = PatternFill('solid', fgColor='C6E0B4')  # light green
    title_fill = PatternFill('solid', fgColor='D9D9D9')   # grey
    normal_align = Alignment(wrap_text=True, vertical='top')
    center_align = Alignment(horizontal='center', vertical='center')
    thin = Side(border_style='thin', color='000000')
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    # Unpack fields
    vuln = finding.get('vulnerabilityType', '')
    severity = finding.get('severity', '')
    src = finding.get('sourceFile', '')
    src_line = finding.get('sourceLine', '')
    src_node = finding.get('sourceNode', '')
    src_code = finding.get('sourceCodeSnippet', '')
    dst = finding.get('destinationFile', '')
    dst_line = finding.get('destinationLine', '')
    dst_node = finding.get('destinationNode', '')
    dst_code = finding.get('destinationCodeSnippet', '')
    cwe = finding.get('cweId', '')

    # Title row spanning several columns (A..E)
    ws.merge_cells(start_row=start_row, start_column=1, end_row=start_row, end_column=5)
    # Use localized title if available
    vuln_title = vuln
    if locale and locale.get(vuln) and locale[vuln].get('title'):
        vuln_title = locale[vuln]['title']
    title_prefix = 'Vulnerability' if lang != 'es' else 'Vulnerabilidad'
    cell = ws.cell(row=start_row, column=1, value=f"{title_prefix} {severity} — {vuln_title}")
    cell.font = Font(bold=True, size=12)
    cell.fill = title_fill
    cell.alignment = center_align
    for col in range(1, 6):
        ws.cell(row=start_row, column=col).border = border

    # Technical details header
    header_row = start_row + 1
    # Use columns B..E (2..5) for details (removes empty column B)
    ws.merge_cells(start_row=header_row, start_column=2, end_row=header_row, end_column=5)
    # localized headers for origin/destination
    origin_header = 'Archivo origen' if lang == 'es' else 'Source file'
    dest_header = 'Archivo destino' if lang == 'es' else 'Destination file'
    cell_origin_header = ws.cell(row=header_row, column=2, value=origin_header)
    cell_origin_header.font = bold
    cell_origin_header.alignment = Alignment(horizontal='center', vertical='center')

    # Origin row (merged across columns B..E)
    origin_row = header_row + 1
    ws.merge_cells(start_row=origin_row, start_column=2, end_row=origin_row, end_column=5)
    ws.cell(row=origin_row, column=2, value=src)
    ws.merge_cells(start_row=origin_row + 1, start_column=2, end_row=origin_row + 1, end_column=5)
    ws.cell(row=origin_row + 1, column=2, value=f"Línea: {src_line}")
    ws.merge_cells(start_row=origin_row + 2, start_column=2, end_row=origin_row + 2, end_column=5)
    ws.cell(row=origin_row + 2, column=2, value=f"Elemento afectado: {src_node}")

    # Destination row (stacked under origin, merged across columns B..E)
    dest_header_row = origin_row + 3
    ws.merge_cells(start_row=dest_header_row, start_column=2, end_row=dest_header_row, end_column=5)
    cell_dest_header = ws.cell(row=dest_header_row, column=2, value=dest_header)
    cell_dest_header.font = bold
    cell_dest_header.alignment = Alignment(horizontal='center', vertical='center')

    dest_row = dest_header_row + 1
    ws.merge_cells(start_row=dest_row, start_column=2, end_row=dest_row, end_column=5)
    ws.cell(row=dest_row, column=2, value=dst)
    ws.merge_cells(start_row=dest_row + 1, start_column=2, end_row=dest_row + 1, end_column=5)
    ws.cell(row=dest_row + 1, column=2, value=f"Línea: {dst_line}")
    ws.merge_cells(start_row=dest_row + 2, start_column=2, end_row=dest_row + 2, end_column=5)
    ws.cell(row=dest_row + 2, column=2, value=f"Elemento destino: {dst_node}")

    # Now merge vertical 'Detalles técnicos' to encompass both origin and destination boxes
    details_end_row = dest_row + 2
    ws.merge_cells(start_row=header_row, start_column=1, end_row=details_end_row, end_column=1)
    details_label = 'Detalles técnicos' if lang == 'es' else 'Technical details'
    cell_det = ws.cell(row=header_row, column=1, value=details_label)
    cell_det.font = bold
    cell_det.alignment = Alignment(horizontal='center', vertical='center')

    # Description rows — use left-title (col A) and content on the right (cols B..E)
    desc_start = details_end_row + 1
    # Merge the left header vertically to match the right-side merged content
    ws.merge_cells(start_row=desc_start, start_column=1, end_row=desc_start + 3, end_column=1)
    desc_label = 'Descripción del riesgo' if lang == 'es' else 'Risk description'
    cell_desc = ws.cell(row=desc_start, column=1, value=desc_label)
    cell_desc.font = bold
    cell_desc.alignment = Alignment(horizontal='center', vertical='center')
    ws.merge_cells(start_row=desc_start, start_column=2, end_row=desc_start + 3, end_column=5)
    # localized content for description
    description_text = None
    if locale and locale.get(vuln) and locale[vuln].get('risk_description'):
        description_text = locale[vuln]['risk_description']
    else:
        description_text = (
            "Sensitive personal data (PII) is being transferred over an unencrypted channel. "
            "If the communication is not protected by SSL/TLS an attacker could intercept and extract this data."
        )
    # Put the description text in the top-left of the merged RHS block (col B)
    ws.cell(row=desc_start, column=2, value=description_text)

    # Impact row
    impact_row = desc_start + 4
    # Impact — same left-title + right-content layout
    # Merge the left header vertically to match the right-hand content block
    ws.merge_cells(start_row=impact_row, start_column=1, end_row=impact_row + 3, end_column=1)
    impact_label = 'Impacto potencial' if lang == 'es' else 'Potential impact'
    cell_impact = ws.cell(row=impact_row, column=1, value=impact_label)
    cell_impact.font = bold
    cell_impact.alignment = Alignment(horizontal='center', vertical='center')
    ws.merge_cells(start_row=impact_row, start_column=2, end_row=impact_row + 3, end_column=5)
    # localized impact list
    impact_text = None
    if locale and locale.get(vuln) and locale[vuln].get('impact'):
        impact_text = '\n'.join(f"• {item}" for item in locale[vuln]['impact'])
    else:
        impact_text = (
            '• Exposure of PII (phone numbers, card data) and privacy violations.\n'
            '• Financial fraud / account compromise risk.\n'
            '• Regulatory non-compliance (PCI, GDPR) and reputational damage.'
        )
    ws.cell(row=impact_row, column=2, value=impact_text)

    # Recommendations row
    rec_row = impact_row + 4
    # Recommendations — left-title + right-content
    # Merge the left header vertically to match the right-hand content block
    ws.merge_cells(start_row=rec_row, start_column=1, end_row=rec_row + 3, end_column=1)
    rec_label = 'Recomendaciones' if lang == 'es' else 'Recommendations'
    cell_rec = ws.cell(row=rec_row, column=1, value=rec_label)
    cell_rec.font = bold
    cell_rec.alignment = Alignment(horizontal='center', vertical='center')
    ws.merge_cells(start_row=rec_row, start_column=2, end_row=rec_row + 3, end_column=5)
    # localized recommendations list
    rec_text = None
    if locale and locale.get(vuln) and locale[vuln].get('recommendations'):
        rec_text = '\n'.join(f"• {item}" for item in locale[vuln]['recommendations'])
    else:
        rec_text = (
            '• Ensure end-to-end TLS (HTTPS) for all external API calls (RestTemplate endpoints).\n'
            '• Validate server/client configuration to avoid plaintext endpoints.\n'
            '• Minimize sent PII (mask/omit) and apply least-privilege data sharing.\n'
            '• Add transport checks / integration tests to enforce HTTPS.'
        )
    # Put recommendations in top-left of RHS merged block (col B)
    ws.cell(row=rec_row, column=2, value=rec_text)

    # CVE/CWE row
    cve_row = rec_row + 4
    # CWE row — put header left, text right (one-line)
    ws.cell(row=cve_row, column=1, value='CWE').font = bold
    ws.cell(row=cve_row, column=1).alignment = Alignment(horizontal='center', vertical='center')
    cwe_text = None
    if locale and locale.get(vuln) and locale[vuln].get('cwe'):
        # localized cwe value (string)
        cwe_text = locale[vuln]['cwe']
    else:
        cwe_text = f'CWE-{cwe}' if cwe else 'N/A'
    ws.merge_cells(start_row=cve_row, start_column=2, end_row=cve_row, end_column=5)
    ws.cell(row=cve_row, column=2, value=cwe_text)

    # Apply wraps and border for the main area
    for r in range(start_row, cve_row + 1):
        for c in range(1, 6):
            cell = ws.cell(row=r, column=c)
            # Keep left-column headers vertically centered — they were explicitly merged earlier.
            # Center the title row + any left-side merged headers (A): title, detalles, description, impact, recommendations, CWE
            if c == 1 and (
                (r == start_row) or
                (header_row <= r <= details_end_row) or
                (desc_start <= r <= desc_start + 3) or
                (impact_row <= r <= impact_row + 3) or
                (rec_row <= r <= rec_row + 3) or
                (r == cve_row)
            ):
                # keep text wrapped but center horizontally & vertically
                cell.alignment = Alignment(wrap_text=True, horizontal='center', vertical='center')
            elif c == 2 and r in (header_row, dest_header_row):
                # Keep Archivo origen/dest header centered
                cell.alignment = Alignment(wrap_text=True, horizontal='center', vertical='center')
            else:
                cell.alignment = Alignment(wrap_text=True, vertical='top')
            cell.border = border

    return cve_row + 2


def generate(out_path=None, languages=None):
    findings = load_findings(IN_JSON)
    # Group findings by severity (case-insensitive)
    from collections import defaultdict
    groups = defaultdict(list)
    for f in findings:
        sev = (f.get('severity') or 'Unknown').strip().capitalize()
        groups[sev].append(f)

    if out_path is None:
        out_path = OUT_XLSX

    if languages is None:
        languages = ['en', 'es']

    wb = Workbook()

    # We'll produce a sheet per severity per language. Use a fixed severity ordering.
    severity_order = ['High', 'Medium', 'Low']

    first = True
    for lang in languages:
        locale = load_locale(lang)
        for sev in severity_order:
            if first and sev == severity_order[0]:
                ws = wb.active
                ws.title = f'{sev} ({lang.upper()})'
                first = False
            else:
                ws = wb.create_sheet(title=f'{sev} ({lang.upper()})')

            # Set some default column widths for readability
            for col in range(1, 6):
                ws.column_dimensions[chr(ord('A') + col - 1)].width = 40

            row = 1
            items = groups.get(sev, [])
            if not items:
                no_found_msg = (f'No {sev.lower()} severity SAST findings found') if lang != 'es' else (f'No se encontraron hallazgos SAST de severidad {sev.lower()}')
                ws.cell(row=row, column=1, value=no_found_msg)
            else:
                # pick one sample per vulnerabilityType for this severity
                seen = set()
                for f in items:
                    vt = f.get('vulnerabilityType')
                    if vt in seen:
                        continue
                    seen.add(vt)
                    row = make_card(ws, row, f, locale=locale, lang=lang)

    wb.save(out_path)
    print('Wrote', out_path)


if __name__ == '__main__':
    # default run produces both English and Spanish sheets
    generate()
