import matplotlib
matplotlib.use("Agg")  # headless backend for saving files
import matplotlib.pyplot as plt
import pandas as pd

df = pd.read_csv("data.csv")
print(df.to_string(index=False))

plt.figure(figsize=(8, 4.5))
plt.plot(df["day"], df["sales"], marker="o")
plt.title("Daily Sales")
plt.xlabel("Day")
plt.ylabel("Sales")
plt.grid(True, alpha=0.3)
plt.tight_layout()
plt.savefig("chart.png", dpi=120)
print("Saved chart.png")
