from openpyxl import load_workbook
wb=load_workbook('..\\sast_high_vulnerabilities.tmp.xlsx')
for sheet in wb.sheetnames:
    print('\n---',sheet)
    ws=wb[sheet]
    for r in range(1,80):
        rowvals=[ws.cell(row=r, column=c).value for c in range(1,6)]
        if any(rowvals):
            print(r,rowvals)
