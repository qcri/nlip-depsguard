from openpyxl import Workbook

wb = Workbook()
wb.active.title = "Summary"
wb.active.append(["Metric", "Value"])
wb.create_sheet("Data").append(["ID", "Name"])
wb.save("report.xlsx")
