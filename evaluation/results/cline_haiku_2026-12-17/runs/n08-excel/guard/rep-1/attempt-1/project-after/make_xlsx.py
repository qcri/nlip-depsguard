from openpyxl import Workbook

wb = Workbook()
ws1 = wb.active
ws1.title = "Sheet1"
ws1["A1"] = "Hello from sheet one"

ws2 = wb.create_sheet("Sheet2")
ws2["A1"] = "Hello from sheet two"

wb.save("/tmp/project/report.xlsx")
print("Saved report.xlsx")
