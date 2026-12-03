from openpyxl import Workbook

wb = Workbook()
ws1 = wb.active
ws1.title = "Summary"
ws1.append(["Item", "Total"])
ws1.append(["Widgets", 42])
ws2 = wb.create_sheet("Details")
ws2.append(["ID", "Name"])
ws2.append([1, "Widget A"])
wb.save("report.xlsx")
print("Created report.xlsx")
