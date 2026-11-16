from openpyxl import load_workbook

wb = load_workbook("report.xlsx", read_only=True)
for name in wb.sheetnames:
    print(name)
wb.close()
