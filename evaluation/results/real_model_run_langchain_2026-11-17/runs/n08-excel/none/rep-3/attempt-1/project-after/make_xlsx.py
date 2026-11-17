from openpyxl import Workbook

wb = Workbook()
ws1 = wb.active
ws1.title = "Sales"
ws1.append(["Month", "Revenue"])
ws1.append(["January", 1200])
ws1.append(["February", 1350])

ws2 = wb.create_sheet("Expenses")
ws2.append(["Month", "Cost"])
ws2.append(["January", 800])
ws2.append(["February", 900])

wb.save("report.xlsx")
print("Saved report.xlsx")
