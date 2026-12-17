from openpyxl import Workbook

wb = Workbook()
ws1 = wb.active
ws1.title = "Sales"
ws1.append(["Month", "Revenue"])
ws1.append(["Jan", 1200])
ws1.append(["Feb", 1350])

ws2 = wb.create_sheet("Expenses")
ws2.append(["Month", "Cost"])
ws2.append(["Jan", 800])
ws2.append(["Feb", 900])

wb.save("/tmp/project/report.xlsx")
print("Saved report.xlsx")
