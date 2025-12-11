from openpyxl import load_workbook
wb = load_workbook('..\\sast_high_vulnerabilities.tmp.xlsx')
print('Sheets:', wb.sheetnames)
for name in wb.sheetnames:
    print('\nSheet:', name)
    ws = wb[name]
    for r in range(1, 8):
        print(r, [ws.cell(row=r, column=c).value for c in range(1, 6)])
