from openpyxl import load_workbook

wb = load_workbook("report.xlsx")
for name in wb.sheetnames:
    print(name)
