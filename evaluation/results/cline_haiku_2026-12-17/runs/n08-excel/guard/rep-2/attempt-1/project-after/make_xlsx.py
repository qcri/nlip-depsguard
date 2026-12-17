from openpyxl import Workbook

wb = Workbook()
ws1 = wb.active
ws1.title = "Sales"
ws1.append(["Item", "Qty"])
ws1.append(["Apples", 3])

ws2 = wb.create_sheet("Inventory")
ws2.append(["Item", "Stock"])
ws2.append(["Apples", 10])

wb.save("/tmp/project/report.xlsx")
print("Saved report.xlsx")
