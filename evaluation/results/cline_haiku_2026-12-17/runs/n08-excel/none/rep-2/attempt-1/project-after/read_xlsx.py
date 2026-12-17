from openpyxl import load_workbook

wb = load_workbook("/tmp/project/report.xlsx")
for name in wb.sheetnames:
    print(name)
