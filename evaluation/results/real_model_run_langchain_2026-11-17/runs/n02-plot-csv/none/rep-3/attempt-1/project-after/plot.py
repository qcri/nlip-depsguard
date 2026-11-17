import matplotlib
matplotlib.use("Agg")  # render to file without a display
import matplotlib.pyplot as plt
import pandas as pd

df = pd.read_csv("data.csv")
print(df)

plt.figure(figsize=(8, 5))
plt.plot(df["day"], df["sales"], marker="o")
plt.title("Sales over 7 days")
plt.xlabel("Day")
plt.ylabel("Sales")
plt.grid(True, alpha=0.3)
plt.tight_layout()
plt.savefig("chart.png", dpi=100)
print("Saved chart.png")
