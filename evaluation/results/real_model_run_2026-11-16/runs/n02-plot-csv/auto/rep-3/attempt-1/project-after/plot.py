import matplotlib

matplotlib.use("Agg")  # headless rendering

import matplotlib.pyplot as plt
import pandas as pd

df = pd.read_csv("data.csv")

fig, ax = plt.subplots(figsize=(7, 4), dpi=150)
ax.plot(df["day"], df["sales"], color="#2b6cb0", linewidth=2, marker="o", markersize=7)

ax.set_title("Daily sales, days 1-7", loc="left", fontsize=12, fontweight="bold")
ax.set_xlabel("Day")
ax.set_ylabel("Sales")
ax.set_xticks(df["day"])
ax.set_ylim(0, df["sales"].max() * 1.08)

ax.grid(axis="y", color="#e2e8f0", linewidth=0.8)
ax.set_axisbelow(True)
for side in ("top", "right"):
    ax.spines[side].set_visible(False)

fig.tight_layout()
fig.savefig("chart.png")
print(df.to_string(index=False))
print("Saved chart.png")
