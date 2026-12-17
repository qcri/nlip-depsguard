from openpyxl import Workbook

wb = Workbook()
ws1 = wb.active
ws1.title = "Sheet1"
ws1.append(["Name", "Value"])
ws1.append(["alpha", 1])

ws2 = wb.create_sheet("Sheet2")
ws2.append(["Name", "Value"])
ws2.append(["beta", 2])

wb.save("/tmp/project/report.xlsx")
print("Saved report.xlsx")
