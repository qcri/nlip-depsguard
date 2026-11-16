import matplotlib

matplotlib.use("Agg")  # render to file, no display needed

import matplotlib.pyplot as plt
import pandas as pd

BLUE = "#2a78d6"  # categorical slot 1, light surface (references/palette.md)
INK = "#0b0b0b"
MUTED = "#6b6b6b"
GRID = "#e6e6e6"

df = pd.read_csv("data.csv")

fig, ax = plt.subplots(figsize=(7, 4), dpi=150)
ax.plot(df["day"], df["sales"], color=BLUE, linewidth=2,
        marker="o", markersize=8, markeredgecolor="white", markeredgewidth=1.5)

ax.set_title("Daily sales, days 1-7", loc="left", color=INK, fontsize=13, pad=12)
ax.set_xlabel("Day", color=MUTED)
ax.set_ylabel("Sales (units)", color=MUTED)
ax.set_xticks(df["day"])
ax.tick_params(colors=MUTED)

# Recessive chrome: light horizontal grid, no top/right frame.
ax.grid(axis="y", color=GRID, linewidth=0.8)
ax.set_axisbelow(True)
for side in ("top", "right", "left"):
    ax.spines[side].set_visible(False)
ax.spines["bottom"].set_color(MUTED)
ax.tick_params(axis="y", length=0)

# One series: no legend; the title names it.
fig.tight_layout()
fig.savefig("chart.png")
print(df.to_string(index=False))
print("saved chart.png")
