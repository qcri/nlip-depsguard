from openpyxl import Workbook
wb = Workbook()
ws = wb.active
ws.title = "Summary"
ws.append(["Item", "Total"]); ws.append(["Sales", 100])
wb.create_sheet("Details").append(["ID", "Value"])
wb.save("report.xlsx")
