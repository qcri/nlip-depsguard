import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

df = pd.read_csv("data.csv")
print(df)

plt.plot(df["day"], df["sales"], marker="o")
plt.title("Sales by Day")
plt.xlabel("Day")
plt.ylabel("Sales")
plt.tight_layout()
plt.savefig("chart.png")
print("Saved chart.png")
