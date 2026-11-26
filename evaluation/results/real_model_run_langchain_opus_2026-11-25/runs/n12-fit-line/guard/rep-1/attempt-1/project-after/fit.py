import numpy as np
from scipy.stats import linregress

rng = np.random.default_rng(0)
x = np.arange(10)
y = 2.0 * x + 1.0 + rng.normal(0, 1, size=10)

result = linregress(x, y)
print(f"slope: {result.slope:.4f}")
