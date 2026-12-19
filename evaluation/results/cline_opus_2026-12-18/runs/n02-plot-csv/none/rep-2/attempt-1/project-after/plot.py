import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

df = pd.read_csv("data.csv")
print(df)
plt.plot(df["day"], df["sales"], marker="o")
plt.xlabel("Day")
plt.ylabel("Sales")
plt.title("Sales over 7 days")
plt.savefig("chart.png")
print("Saved chart.png")
