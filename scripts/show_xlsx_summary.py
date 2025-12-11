from openpyxl import load_workbook
import sys
wb = load_workbook(sys.argv[1])
print('Sheets:', wb.sheetnames)
for name in wb.sheetnames:
    print('\n--- Sheet:', name)
    ws = wb[name]
    for r in range(1, 10):
        print(r, [ws.cell(row=r, column=c).value for c in range(1, 6)])
