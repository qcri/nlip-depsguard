import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

df = pd.read_csv("data.csv")
print(df)

fig, ax = plt.subplots(figsize=(7, 4), facecolor="#fcfcfb")
ax.set_facecolor("#fcfcfb")
ax.plot(df["day"], df["sales"], color="#2a78d6", linewidth=2, marker="o", markersize=8)
ax.set_title("Daily sales", loc="left")
ax.set_ylabel("Sales")
ax.grid(axis="y", color="#e5e5e3")
ax.spines[["top", "right"]].set_visible(False)
ax.annotate(f"{df.sales.max()}", (df.sales.idxmax(), df.sales.max()),
            textcoords="offset points", xytext=(0, 8), ha="center")
fig.tight_layout()
fig.savefig("chart.png", dpi=120)
print("Saved chart.png")
