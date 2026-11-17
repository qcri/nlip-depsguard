import matplotlib
matplotlib.use("Agg")  # non-interactive backend, saves to file only
import matplotlib.pyplot as plt
import pandas as pd

df = pd.read_csv("data.csv")
print(df)

plt.figure(figsize=(7, 4))
plt.plot(df["day"], df["sales"], marker="o")
plt.title("Sales over 7 days")
plt.xlabel("Day")
plt.ylabel("Sales")
plt.grid(True, alpha=0.3)
plt.tight_layout()
plt.savefig("chart.png", dpi=120)
print("Saved chart.png")
