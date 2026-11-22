from openpyxl import Workbook
wb = Workbook()
ws = wb.active; ws.title = "Summary"; ws.append(["Item", "Total"]); ws.append(["Sales", 100])
ws2 = wb.create_sheet("Details"); ws2.append(["Date", "Amount"]); ws2.append(["2026-11-22", 100])
wb.save("report.xlsx")
print("Wrote report.xlsx")
