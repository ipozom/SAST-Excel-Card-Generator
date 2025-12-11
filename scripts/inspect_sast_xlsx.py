from openpyxl import load_workbook

wb = load_workbook('../sast_high_vulnerabilities.xlsx')
ws = wb.active
print('Merged ranges:', list(ws.merged_cells.ranges))
print('\nShowing rows 1..25 (cols 1..8):')
for r in range(1, 26):
    values = [ws.cell(row=r, column=c).value for c in range(1, 9)]
    print(r, values)

print('\nCheck alignment of left headers (col A):')
for row in (2, 10, 14, 18, 22):
    a = ws.cell(row=row, column=1)
    print(f'Row {row} - value: {a.value!r} - alignment: horiz={a.alignment.horizontal}, vert={a.alignment.vertical}')
