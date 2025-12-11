from openpyxl import load_workbook
from pathlib import Path

WB = Path(__file__).resolve().parents[1] / 'sast_low_vulnerabilities.tmp.xlsx'

def count_cards(ws):
    # Count rows in column A that contain 'Vulnerability' or localized Spanish 'Vulnerabilidad'
    cnt = 0
    for row in range(1, ws.max_row + 1):
        v = ws.cell(row=row, column=1).value
        if isinstance(v, str) and (v.startswith('Vulnerability') or v.startswith('Vulnerabilidad')):
            cnt += 1
    return cnt

def main():
    if not WB.exists():
        print('Workbook not found:', WB)
        return
    wb = load_workbook(WB)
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
                for r2 in range(row+1, min(ws.max_row, row+40)):
                    cellv = ws.cell(row=r2, column=2).value
                    if isinstance(cellv, str) and cellv.strip():
                        desc = cellv
                        break
                print('  First card title ->', title)
                print('  First card description snippet ->', (desc[:160] + '...') if desc else '(no desc)')
                break

if __name__ == '__main__':
    main()
