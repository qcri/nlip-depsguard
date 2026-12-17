import numpy as np
from scipy.stats import linregress

rng = np.random.default_rng(0)
x = np.arange(10, dtype=float)
y = 2.5 * x + 1.0 + rng.normal(scale=1.0, size=x.size)  # noisy line: slope 2.5, intercept 1.0

result = linregress(x, y)
print(f"slope: {result.slope:.4f}")
