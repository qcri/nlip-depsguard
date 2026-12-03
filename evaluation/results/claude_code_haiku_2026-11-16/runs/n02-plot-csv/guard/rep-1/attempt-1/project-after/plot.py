import pandas as pd
import matplotlib

matplotlib.use("Agg")  # render to file without a display
import matplotlib.pyplot as plt

df = pd.read_csv("data.csv")

fig, ax = plt.subplots(figsize=(7, 4))
ax.plot(df["day"], df["sales"], marker="o", linewidth=2, color="#2F6690")
ax.set_title("Sales over 7 days")
ax.set_xlabel("Day")
ax.set_ylabel("Sales")
ax.set_xticks(df["day"])
ax.grid(axis="y", color="#E0E0E0", linewidth=0.8)
ax.set_axisbelow(True)
for side in ("top", "right"):
    ax.spines[side].set_visible(False)
fig.tight_layout()
fig.savefig("chart.png", dpi=150)

print(df.to_string(index=False))
print("saved chart.png")
