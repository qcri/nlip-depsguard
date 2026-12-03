from openpyxl import Workbook

wb = Workbook()
summary = wb.active
summary.title = "Summary"
summary.append(["Metric", "Value"])
summary.append(["Total sales", 1500])

details = wb.create_sheet("Details")
details.append(["Date", "Item", "Amount"])
details.append(["2026-11-01", "Widget", 1000])
details.append(["2026-11-02", "Gadget", 500])

wb.save("report.xlsx")
print("Wrote report.xlsx")
