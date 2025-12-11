from pathlib import Path
from generate_sast_high_xlsx import load_locale, make_card
import json

ROOT = Path(__file__).resolve().parents[1]
IN_JSON = ROOT / 'sast_findings_priority.json'
OUT_XLSX = ROOT / 'sast_low_vulnerabilities.tmp.xlsx'

def load_findings(path):
    with path.open('r', encoding='utf-8') as fh:
        return json.load(fh)

def generate_low(out_path=None, languages=None):
    findings = load_findings(IN_JSON)

    # Keep only Low severity
    items = [f for f in findings if (f.get('severity') or '').strip().lower() == 'low']

    # select one sample per vulnerability type
    seen = set()
    samples = []
    for f in items:
        vt = f.get('vulnerabilityType')
        if vt in seen:
            continue
        seen.add(vt)
        samples.append(f)

    if languages is None:
        languages = ['en', 'es']

    # Create workbook using the helpers defined in generate_sast_high_xlsx
    from openpyxl import Workbook

    wb = Workbook()
    first = True

    for lang in languages:
        locale = load_locale(lang)
        title = f'Low ({lang.upper()})'
        if first:
            ws = wb.active
            ws.title = title
            first = False
        else:
            ws = wb.create_sheet(title=title)

        # default widths
        for col in range(1, 6):
            ws.column_dimensions[chr(ord('A') + col - 1)].width = 40

        row = 1
        if not samples:
            ws.cell(row=row, column=1, value=("No low severity SAST findings found" if lang != 'es' else 'No se encontraron hallazgos SAST de severidad baja'))
        else:
            for f in samples:
                row = make_card(ws, row, f, locale=locale, lang=lang)

    if out_path is None:
        out_path = OUT_XLSX
    wb.save(out_path)
    print('Wrote', out_path)

if __name__ == '__main__':
    generate_low()
