from openpyxl import load_workbook
wb = load_workbook('../sast_high_vulnerabilities.tmp.xlsx')
ws = wb.active
print('Merged ranges:', list(ws.merged_cells.ranges))
print('\nShowing rows 8..16 (cols 1..5):')
for r in range(8, 17):
    values = [ws.cell(row=r, column=c).value for c in range(1, 6)]
    print(r, values)

print('\nAlignment check for left headers (col A):')
for row in (1, 2, 10, 14, 18, 22):
    a = ws.cell(row=row, column=1)
    print(f'Row {row} - value: {a.value!r} - alignment: horiz={a.alignment.horizontal}, vert={a.alignment.vertical}')

print('\nAlignment check for origin/dest headers (col B):')
for row in (2, 6):
    b = ws.cell(row=row, column=2)
    print(f'Row {row} - value: {b.value!r} - alignment: horiz={b.alignment.horizontal}, vert={b.alignment.vertical}')
