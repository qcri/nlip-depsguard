from openpyxl import Workbook

wb = Workbook()
ws1 = wb.active
ws1.title = "Summary"
ws1.append(["Item", "Total"])
ws1.append(["Sales", 100])
ws2 = wb.create_sheet("Details")
ws2.append(["Date", "Amount"])
ws2.append(["2026-12-18", 100])
wb.save("report.xlsx")
print("Created report.xlsx")
