import pandas as pd
import matplotlib
matplotlib.use("Agg")  # headless backend so no display is needed
import matplotlib.pyplot as plt

df = pd.read_csv("data.csv")
print(df)

fig, ax = plt.subplots(figsize=(6, 4))
ax.plot(df["day"], df["sales"], marker="o")
ax.set_title("Sales over 7 days")
ax.set_xlabel("Day")
ax.set_ylabel("Sales")
ax.grid(True, alpha=0.3)
fig.tight_layout()
fig.savefig("chart.png", dpi=120)
print("Saved chart.png")
