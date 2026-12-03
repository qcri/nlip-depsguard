from openpyxl import load_workbook

wb = load_workbook("report.xlsx")
print(wb.sheetnames)
