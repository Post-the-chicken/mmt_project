"""Xuất bảng phân loại: python export_categories.py"""
import csv, os
from main import FILTER_GROUPS
out = os.path.join(os.path.dirname(__file__), "..", "docs", "PHAN_LOAI.csv")
with open(out, "w", newline="", encoding="utf-8-sig") as f:
    w = csv.writer(f)
    w.writerow(["ten_mien", "nhom"])
    w.writerows((d, g) for g, items in FILTER_GROUPS.items() for d in items)
print(out)
