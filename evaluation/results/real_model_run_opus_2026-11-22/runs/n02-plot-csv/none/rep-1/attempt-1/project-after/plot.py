import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

df = pd.read_csv("data.csv")
print(df)

fig, ax = plt.subplots(figsize=(7, 4), facecolor="#fcfcfb")
ax.set_facecolor("#fcfcfb")
ax.plot(df["day"], df["sales"], color="#2a78d6", linewidth=2, marker="o", markersize=8)
ax.set_title("Daily sales", loc="left", color="#0b0b0b")
ax.set_ylabel("Sales", color="#52514e")
ax.tick_params(colors="#52514e")
ax.grid(axis="y", color="#e6e5e1", linewidth=0.8)
for s in ("top", "right", "left"):
    ax.spines[s].set_visible(False)
ax.set_ylim(0, df["sales"].max() * 1.15)
fig.tight_layout()
fig.savefig("chart.png", dpi=150)
print("Saved chart.png")
