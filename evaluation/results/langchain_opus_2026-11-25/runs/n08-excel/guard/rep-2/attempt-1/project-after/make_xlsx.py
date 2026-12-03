from openpyxl import Workbook

wb = Workbook()
ws1 = wb.active
ws1.title = "Summary"
ws1.append(["Item", "Total"])
ws1.append(["Apples", 10])
ws2 = wb.create_sheet("Details")
ws2.append(["Date", "Item", "Qty"])
ws2.append(["2024-01-01", "Apples", 10])
wb.save("report.xlsx")
print("Created report.xlsx")
