from openpyxl import Workbook

wb = Workbook()
ws1 = wb.active
ws1.title = "Summary"
ws1.append(["Metric", "Value"])
ws1.append(["Total", 42])

ws2 = wb.create_sheet("Details")
ws2.append(["Item", "Count"])
ws2.append(["Apples", 3])

wb.save("report.xlsx")
print("Saved report.xlsx")
