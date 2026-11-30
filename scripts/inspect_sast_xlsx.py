"""Check merged ranges, alignments, sheet names, labels, and hyperlinks."""
import sys
from pathlib import Path

from openpyxl import load_workbook

ROOT = Path(__file__).resolve().parents[1]

SPANISH_PREFIXES = (
    'Línea:',
    'Elemento afectado:',
    'Elemento destino:',
    'Ocurrencias en el escaneo:',
    'Enlace Checkmarx:',
)
SPANISH_EXACT = {
    'Detalles técnicos',
    'Descripción del riesgo',
    'Impacto potencial',
    'Recomendaciones',
    'Archivo origen',
    'Archivo destino',
}
HEADER_LABELS = SPANISH_EXACT | {
    'Technical details',
    'Risk description',
    'Potential impact',
    'Recommendations',
    'CWE',
    'Source file',
    'Destination file',
}
LINK_PREFIXES = ('Checkmarx link:', 'Enlace Checkmarx:')
OCCURRENCE_PREFIXES = ('Occurrences in scan:', 'Ocurrencias en el escaneo:')


def configure_stdio():
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, 'reconfigure', None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding='utf-8', errors='replace')
        except Exception:
            pass


def ranges_overlap(a, b):
    return not (
        a.max_row < b.min_row or b.max_row < a.min_row
        or a.max_col < b.min_col or b.max_col < a.min_col
    )


def fill_hex(cell):
    fg = cell.fill.fgColor if cell.fill is not None else None
    if fg is None:
        return ''
    rgb = getattr(fg, 'rgb', None)
    if isinstance(rgb, str) and rgb:
        return rgb[-6:].upper()
    return ''


def is_spanish_label(value):
    if not isinstance(value, str):
        return False
    text = value.strip()
    if text in SPANISH_EXACT or text.startswith('Vulnerabilidad '):
        return True
    return text.startswith(SPANISH_PREFIXES)


def resolve_default_workbook():
    for name in ('sast_high_vulnerabilities.xlsx', 'sast_high_vulnerabilities.tmp.xlsx'):
        path = ROOT / name
        if path.exists():
            return path
    return None


def inspect(path):
    configure_stdio()
    path = Path(path)
    failures = []
    if not path.exists():
        print('Workbook not found:', path)
        return 1

    print('Workbook:', path.resolve())
    wb = load_workbook(path)
    print('Sheets:', wb.sheetnames)

    for name in wb.sheetnames:
        if len(name) > 31:
            failures.append(f'sheet title longer than 31 characters: {name!r}')
        ws = wb[name]
        merged = list(ws.merged_cells.ranges)
        print(f'\nSheet: {name}  merges={len(merged)}  rows={ws.max_row}')
        for i, left in enumerate(merged):
            for right in merged[i + 1:]:
                if ranges_overlap(left, right):
                    failures.append(f'{name}: overlapping merges {left} and {right}')

        cards = 0
        occurrences = 0
        hyperlinks = 0
        spanish_on_en = []
        centered_headers = 0
        for row in range(1, (ws.max_row or 0) + 1):
            for col in range(1, 6):
                cell = ws.cell(row=row, column=col)
                value = cell.value
                if not isinstance(value, str):
                    continue
                text = value.strip()
                if text.startswith(('Vulnerability ', 'Vulnerabilidad ')):
                    cards += 1
                    if name.startswith('Critical') and col == 1:
                        color = fill_hex(cell)
                        if color != 'F4CCCC':
                            failures.append(f'{name}: Critical title fill is {color or "(none)"}, expected F4CCCC')
                    horiz = cell.alignment.horizontal
                    vert = cell.alignment.vertical
                    if horiz != 'center' or vert != 'center':
                        failures.append(f'{name}!{cell.coordinate}: title alignment {horiz}/{vert}')
                if text in HEADER_LABELS:
                    horiz = cell.alignment.horizontal
                    vert = cell.alignment.vertical
                    centered_headers += 1
                    if horiz != 'center' or vert != 'center':
                        failures.append(f'{name}!{cell.coordinate}: header {text!r} alignment {horiz}/{vert}')
                if text.startswith(OCCURRENCE_PREFIXES):
                    occurrences += 1
                if text.startswith(LINK_PREFIXES):
                    target = cell.hyperlink.target if cell.hyperlink is not None else None
                    if not target:
                        failures.append(f'{name}!{cell.coordinate}: Checkmarx link is not a hyperlink')
                    else:
                        hyperlinks += 1
                if name.endswith('(EN)') and is_spanish_label(text):
                    spanish_on_en.append(f'{cell.coordinate}={text[:80]}')

        print(f'  cards={cards} occurrence_rows={occurrences} hyperlinks={hyperlinks} centered_headers={centered_headers}')
        if name.endswith('(EN)') and spanish_on_en:
            failures.append(f'{name}: Spanish labels on English sheet: {spanish_on_en[:5]}')
        if cards and occurrences < cards:
            failures.append(f'{name}: {cards} cards but only {occurrences} occurrence rows')
        if cards and name.endswith('(ES)'):
            # A populated Spanish sheet should carry at least one localized technical label.
            found_es = False
            for row in range(1, min(ws.max_row or 0, 40) + 1):
                value = ws.cell(row=row, column=2).value
                if isinstance(value, str) and value.strip().startswith(SPANISH_PREFIXES):
                    found_es = True
                    break
            if not found_es:
                failures.append(f'{name}: no Spanish technical labels found in the first card')

        print('  First rows:')
        for row in range(1, min(ws.max_row or 0, 12) + 1):
            values = [ws.cell(row=row, column=c).value for c in range(1, 6)]
            print(f'  {row}', values)

    if failures:
        print('\nFAILED checks:')
        for item in failures:
            print(' -', item)
        return 1
    print('\nOK: merges, alignments, sheet names, labels, and hyperlinks look valid.')
    return 0


def main():
    path = resolve_default_workbook()
    if path is None:
        print('Workbook not found under', ROOT)
        print('Looked for sast_high_vulnerabilities.xlsx and sast_high_vulnerabilities.tmp.xlsx')
        return 1
    return inspect(path)


if __name__ == '__main__':
    sys.exit(main())
