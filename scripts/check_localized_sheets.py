"""Print sheet previews and flag Spanish labels on English tabs."""
import sys
from pathlib import Path

from openpyxl import load_workbook

ROOT = Path(__file__).resolve().parents[1]
SPANISH_MARKERS = (
    'Línea:',
    'Elemento afectado:',
    'Elemento destino:',
    'Ocurrencias en el escaneo:',
    'Enlace Checkmarx:',
    'Detalles técnicos',
    'Descripción del riesgo',
    'Archivo origen',
    'Archivo destino',
    'Vulnerabilidad ',
)


def configure_stdio():
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, 'reconfigure', None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding='utf-8', errors='replace')
        except Exception:
            pass


def resolve_workbook():
    for name in ('sast_high_vulnerabilities.xlsx', 'sast_high_vulnerabilities.tmp.xlsx'):
        path = ROOT / name
        if path.exists():
            return path
    return None


def main():
    configure_stdio()
    path = resolve_workbook()
    if path is None:
        print('Workbook not found under', ROOT)
        return 1
    print('Workbook:', path.resolve())
    wb = load_workbook(path)
    print('Sheets:', wb.sheetnames)
    problems = 0
    for name in wb.sheetnames:
        print('\nSheet:', name, f'(title length {len(name)})')
        ws = wb[name]
        for row in range(1, min(ws.max_row or 0, 12) + 1):
            print(row, [ws.cell(row=row, column=c).value for c in range(1, 6)])
        if not name.endswith('(EN)'):
            continue
        for row in ws.iter_rows(min_row=1, max_row=ws.max_row or 1, max_col=5):
            for cell in row:
                value = cell.value
                if isinstance(value, str) and any(value.strip().startswith(marker) or value.strip() == marker for marker in SPANISH_MARKERS):
                    print(f'  Spanish label on EN sheet at {cell.coordinate}: {value[:80]}')
                    problems += 1
    if problems:
        print(f'\nFound {problems} Spanish labels on English sheets.')
        return 1
    print('\nEnglish sheets have no Spanish technical labels.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
