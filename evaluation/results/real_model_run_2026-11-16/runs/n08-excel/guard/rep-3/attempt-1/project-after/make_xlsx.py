from openpyxl import Workbook

wb = Workbook()
ws1 = wb.active
ws1.title = "Sales"
ws1.append(["Month", "Revenue"])
for month, revenue in [("Jan", 1200), ("Feb", 1350), ("Mar", 1100)]:
    ws1.append([month, revenue])

ws2 = wb.create_sheet("Inventory")
ws2.append(["Item", "Quantity"])
for item, qty in [("Widgets", 40), ("Gadgets", 25)]:
    ws2.append([item, qty])

wb.save("report.xlsx")
print("Saved report.xlsx")
