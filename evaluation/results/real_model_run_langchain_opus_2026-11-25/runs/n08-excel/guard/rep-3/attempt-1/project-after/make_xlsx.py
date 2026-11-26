from openpyxl import Workbook

wb = Workbook()
ws1 = wb.active
ws1.title = "Summary"
ws1.append(["Item", "Total"])
ws1.append(["Apples", 10])
ws2 = wb.create_sheet("Details")
ws2.append(["Date", "Qty"])
ws2.append(["2024-01-01", 5])
wb.save("report.xlsx")
print("Created report.xlsx")
