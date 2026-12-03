from openpyxl import Workbook
wb = Workbook()
ws = wb.active; ws.title = "Summary"; ws.append(["Item", "Value"]); ws.append(["Total", 42])
ws2 = wb.create_sheet("Details"); ws2.append(["Name", "Qty"]); ws2.append(["Widget", 7])
wb.save("report.xlsx")
print("Wrote report.xlsx")
