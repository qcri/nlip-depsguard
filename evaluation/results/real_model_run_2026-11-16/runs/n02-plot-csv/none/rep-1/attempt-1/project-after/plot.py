import matplotlib

matplotlib.use("Agg")  # render to file; no display needed

import matplotlib.pyplot as plt
import pandas as pd

SURFACE = "#fcfcfb"
TEXT_PRIMARY = "#0b0b0b"
TEXT_SECONDARY = "#52514e"
SERIES_1 = "#2a78d6"  # reference palette, light mode, categorical slot 1
GRID = "#e4e3df"

df = pd.read_csv("data.csv")

fig, ax = plt.subplots(figsize=(7, 4), facecolor=SURFACE)
ax.set_facecolor(SURFACE)

ax.plot(
    df["day"],
    df["sales"],
    color=SERIES_1,
    linewidth=2,
    marker="o",
    markersize=8,
    markeredgecolor=SURFACE,
    markeredgewidth=2,
)

ax.set_title("Sales by day", loc="left", color=TEXT_PRIMARY, fontsize=13, pad=12)
ax.set_xlabel("Day", color=TEXT_SECONDARY)
ax.set_ylabel("Sales", color=TEXT_SECONDARY)
ax.set_xticks(df["day"])
ax.tick_params(colors=TEXT_SECONDARY)
ax.grid(axis="y", color=GRID, linewidth=0.8)
ax.set_axisbelow(True)
for side in ("top", "right", "left"):
    ax.spines[side].set_visible(False)
ax.spines["bottom"].set_color(GRID)

fig.tight_layout()
fig.savefig("chart.png", dpi=150, facecolor=SURFACE)
print(df.to_string(index=False))
print("Saved chart.png")
