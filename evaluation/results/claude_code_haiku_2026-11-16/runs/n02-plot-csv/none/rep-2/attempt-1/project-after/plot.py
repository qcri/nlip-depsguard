import matplotlib

matplotlib.use("Agg")  # render to file without a display

import matplotlib.pyplot as plt
import pandas as pd

df = pd.read_csv("data.csv")

fig, ax = plt.subplots(figsize=(7, 4))
ax.plot(df["day"], df["sales"], color="#2b6cb0", linewidth=2, marker="o", markersize=6)

ax.set_title("Daily sales, days 1-7")
ax.set_xlabel("Day")
ax.set_ylabel("Sales (units)")
ax.set_xticks(df["day"])
ax.grid(axis="y", color="#e2e8f0", linewidth=0.8)
ax.set_axisbelow(True)
for side in ("top", "right"):
    ax.spines[side].set_visible(False)

fig.tight_layout()
fig.savefig("chart.png", dpi=150)
print(df.to_string(index=False))
print("Saved chart.png")
