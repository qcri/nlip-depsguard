from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # headless rendering; no display needed
import matplotlib.pyplot as plt
import pandas as pd

HERE = Path(__file__).resolve().parent
df = pd.read_csv(HERE / "data.csv")

fig, ax = plt.subplots(figsize=(8, 4.5), dpi=150)
ax.plot(df["day"], df["sales"], color="#2563eb", linewidth=2, marker="o", markersize=6)

ax.set_title("Daily sales, days 1-7", loc="left", fontsize=13, fontweight="bold")
ax.set_xlabel("Day")
ax.set_ylabel("Sales (units)")
ax.set_xticks(df["day"])
ax.set_ylim(bottom=0)
ax.grid(axis="y", color="#e5e7eb", linewidth=0.8)
ax.set_axisbelow(True)
for side in ("top", "right"):
    ax.spines[side].set_visible(False)

fig.tight_layout()
fig.savefig(HERE / "chart.png")
print(f"Wrote {HERE / 'chart.png'} from {len(df)} rows")
