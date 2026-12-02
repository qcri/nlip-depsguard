from openpyxl import Workbook

wb = Workbook()
summary = wb.active
summary.title = "Summary"
summary.append(["Metric", "Value"])
summary.append(["Total sales", 1500])
summary.append(["Average order", 75])

details = wb.create_sheet("Details")
details.append(["Date", "Item", "Amount"])
details.append(["2026-11-01", "Widget", 10])
details.append(["2026-11-02", "Gadget", 25])

wb.save("/tmp/project/report.xlsx")
print("Wrote report.xlsx")
