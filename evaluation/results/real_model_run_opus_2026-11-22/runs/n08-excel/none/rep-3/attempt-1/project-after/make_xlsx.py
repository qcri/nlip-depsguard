from openpyxl import Workbook
wb = Workbook()
wb.active.title = "Summary"
wb.active.append(["Item", "Value"])
wb.create_sheet("Data").append(["A", 1])
wb.save("report.xlsx")
print("Created report.xlsx")
