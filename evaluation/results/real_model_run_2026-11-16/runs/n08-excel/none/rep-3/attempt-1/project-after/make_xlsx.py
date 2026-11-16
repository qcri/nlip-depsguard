from openpyxl import Workbook

wb = Workbook()

sales = wb.active
sales.title = "Sales"
sales.append(["Month", "Revenue"])
for month, revenue in [("Jan", 1200), ("Feb", 1350), ("Mar", 1420)]:
    sales.append([month, revenue])

costs = wb.create_sheet("Costs")
costs.append(["Month", "Expense"])
for month, expense in [("Jan", 800), ("Feb", 900), ("Mar", 950)]:
    costs.append([month, expense])

wb.save("report.xlsx")
print("Wrote report.xlsx")
