from openpyxl import Workbook

wb = Workbook()
ws1 = wb.active
ws1.title = "Summary"
ws1.append(["Item", "Total"])
ws1.append(["Widgets", 42])
ws2 = wb.create_sheet("Details")
ws2.append(["Date", "Item", "Qty"])
ws2.append(["2026-11-22", "Widgets", 42])
wb.save("report.xlsx")
print("Wrote report.xlsx")
