import matplotlib

matplotlib.use("Agg")  # render to file, no display needed

import matplotlib.pyplot as plt
import pandas as pd

LINE_COLOR = "#2a78d6"  # default single sequential hue (dataviz palette, light surface)
GRID_COLOR = "#e4e3df"

df = pd.read_csv("data.csv")

fig, ax = plt.subplots(figsize=(7, 4), dpi=150)
ax.plot(
    df["day"],
    df["sales"],
    color=LINE_COLOR,
    linewidth=2,
    marker="o",
    markersize=8,
)

ax.set_title("Daily sales, days 1-7")  # single series: title names it, no legend
ax.set_xlabel("Day")
ax.set_ylabel("Sales")
ax.set_xticks(df["day"])
ax.grid(axis="y", color=GRID_COLOR, linewidth=0.8)
ax.set_axisbelow(True)
for side in ("top", "right"):
    ax.spines[side].set_visible(False)

fig.tight_layout()
fig.savefig("chart.png")
print(df.to_string(index=False))
print("Saved chart.png")
