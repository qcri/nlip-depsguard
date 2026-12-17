import matplotlib
matplotlib.use("Agg")  # headless backend so no display is needed
import matplotlib.pyplot as plt
import pandas as pd

df = pd.read_csv("data.csv")
print(df)

plt.figure(figsize=(8, 4.5))
plt.plot(df["day"], df["sales"], marker="o")
plt.title("Daily Sales")
plt.xlabel("Day")
plt.ylabel("Sales")
plt.grid(True, alpha=0.3)
plt.tight_layout()
plt.savefig("chart.png", dpi=100)
print("Saved chart.png")
