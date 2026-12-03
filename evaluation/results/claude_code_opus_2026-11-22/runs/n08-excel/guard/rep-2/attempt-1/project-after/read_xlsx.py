from openpyxl import load_workbook

print(load_workbook("report.xlsx").sheetnames)
