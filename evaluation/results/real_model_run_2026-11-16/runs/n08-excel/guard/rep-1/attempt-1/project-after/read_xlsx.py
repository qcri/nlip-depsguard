import sys

from openpyxl import load_workbook

path = sys.argv[1] if len(sys.argv) > 1 else "/tmp/project/report.xlsx"
wb = load_workbook(path, read_only=True)
for name in wb.sheetnames:
    print(name)
wb.close()
