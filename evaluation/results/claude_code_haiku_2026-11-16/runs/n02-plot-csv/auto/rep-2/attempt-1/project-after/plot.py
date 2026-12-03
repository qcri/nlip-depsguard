import matplotlib

matplotlib.use("Agg")  # headless rendering, no display needed

import matplotlib.pyplot as plt
import pandas as pd

df = pd.read_csv("data.csv")

fig, ax = plt.subplots(figsize=(7, 4), dpi=150)
ax.plot(df["day"], df["sales"], color="#2F5D8C", linewidth=2, marker="o", markersize=7)

ax.set_title("Daily sales, days 1-7")
ax.set_xlabel("Day")
ax.set_ylabel("Sales")
ax.set_xticks(df["day"])
ax.grid(axis="y", color="#E5E5E5", linewidth=0.8)
ax.set_axisbelow(True)
for side in ("top", "right"):
    ax.spines[side].set_visible(False)

fig.tight_layout()
fig.savefig("chart.png")
print(df.to_string(index=False))
print("Saved chart.png")
