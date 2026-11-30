from openpyxl import load_workbook
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WB_CANDIDATES = (
    ROOT / 'sast_low_vulnerabilities.xlsx',
    ROOT / 'sast_low_vulnerabilities.tmp.xlsx',
)


def resolve_wb():
    for path in WB_CANDIDATES:
        if path.exists():
            return path
    return WB_CANDIDATES[0]

def count_cards(ws):
    # Count rows in column A that contain 'Vulnerability' or localized Spanish 'Vulnerabilidad'
    cnt = 0
    for row in range(1, ws.max_row + 1):
        v = ws.cell(row=row, column=1).value
        if isinstance(v, str) and (v.startswith('Vulnerability') or v.startswith('Vulnerabilidad')):
            cnt += 1
    return cnt

def main():
    wb_path = resolve_wb()
    if not wb_path.exists():
        print('Workbook not found:', wb_path)
        return
    print('Workbook:', wb_path)
    wb = load_workbook(wb_path)
    print('Sheets:', wb.sheetnames)
    for name in wb.sheetnames:
        ws = wb[name]
        n = count_cards(ws)
        print(f'Sheet "{name}" — cards: {n}')
        # print the first card's title and risk description for quick visual verification
        for row in range(1, ws.max_row + 1):
            v = ws.cell(row=row, column=1).value
            if isinstance(v, str) and (v.startswith('Vulnerability') or v.startswith('Vulnerabilidad')):
                title = v
                # description is placed later: search next rows for a cell in col 2 containing 'Risk description' text
                desc = None
                for r2 in range(row + 1, min(ws.max_row, row + 40) + 1):
                    label = ws.cell(row=r2, column=1).value
                    if isinstance(label, str) and label.strip() in ('Risk description', 'Descripción del riesgo'):
                        desc = ws.cell(row=r2, column=2).value
                        break
                print('  First card title ->', title)
                print('  First card description snippet ->', (desc[:160] + '...') if desc else '(no desc)')
                break

if __name__ == '__main__':
    main()
