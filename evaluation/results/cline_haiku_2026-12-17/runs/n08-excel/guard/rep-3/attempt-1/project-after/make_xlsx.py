from openpyxl import Workbook

wb = Workbook()
ws1 = wb.active
ws1.title = "Sales"
ws1.append(["Month", "Revenue"])
ws1.append(["Jan", 1000])
ws1.append(["Feb", 1500])

ws2 = wb.create_sheet("Inventory")
ws2.append(["Item", "Quantity"])
ws2.append(["Widget", 42])
ws2.append(["Gadget", 17])

wb.save("report.xlsx")
print("Saved report.xlsx")
