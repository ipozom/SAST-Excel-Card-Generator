"""Print non-empty card rows from the generated workbook."""
import sys
from pathlib import Path

from openpyxl import load_workbook

ROOT = Path(__file__).resolve().parents[1]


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
    for name in ('sast_high_vulnerabilities.tmp.xlsx', 'sast_high_vulnerabilities.xlsx'):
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
    for sheet in wb.sheetnames:
        print('\n---', sheet)
        ws = wb[sheet]
        shown = 0
        for row in range(1, (ws.max_row or 0) + 1):
            values = [ws.cell(row=row, column=c).value for c in range(1, 6)]
            if any(values):
                print(row, values)
                shown += 1
            if shown >= 200:
                print('... truncated at 200 non-empty rows')
                break
    return 0


if __name__ == '__main__':
    sys.exit(main())
